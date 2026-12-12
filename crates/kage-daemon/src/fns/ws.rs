//! `ws.*`: live WebSockets the proxy relays — list them, inject messages into them, close
//! them. Recorded messages (live or closed sockets) read through `ws.messages` and
//! `ws.message`; scripted conversations replay through `http.ws`.

use std::time::{Duration, Instant};

use base64::Engine as _;
use kage_engine::WsInject;
use kage_hook::{Filter, FilterInput};
use kage_proxy::StreamMessage;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use regex::Regex;
use serde_json::{Value, json};

use crate::daemon::Cx;
use crate::util::proxy_err;

/// Messages one `ws.messages` page holds at most.
const PAGE_MAX: i64 = 200;

/// The longest `ws.messages` regex, in bytes.
const REGEX_MAX: usize = 1024;

/// How long the `ws.messages` Rhai filter may run on one message.
const FILTER_BUDGET: Duration = Duration::from_millis(50);

/// The `ws.messages` content filters; all empty: none.
#[derive(Debug, Default)]
struct MsgFilters {
    /// `""`, `text` or `binary`.
    msg_type: String,
    regex: Option<Regex>,
    filter: Option<Filter>,
}

impl MsgFilters {
    fn from_args(a: &Args<'_>) -> Result<Self, CallError> {
        let msg_type = a.str_or("type", "");
        if !matches!(msg_type.as_str(), "" | "text" | "binary") {
            return Err(CallError::usage(format!(
                "type must be text or binary, got {msg_type:?}"
            )));
        }
        let regex = a
            .str("regex")
            .map(|r| {
                if r.len() > REGEX_MAX {
                    return Err(CallError::usage(format!(
                        "regex: at most {REGEX_MAX} bytes"
                    )));
                }
                Regex::new(&r).map_err(|e| CallError::usage(format!("regex: {e}")))
            })
            .transpose()?;
        let filter = a
            .str("filter")
            .map(|src| {
                Filter::compile(&src).map_err(|e| {
                    CallError::usage(format!("filter: {e}"))
                        .with_hint("a Rhai expression over `f`, e.g. f.ws_text.contains(\"token\")")
                })
            })
            .transpose()?;
        Ok(Self {
            msg_type,
            regex,
            filter,
        })
    }

    fn active(&self) -> bool {
        !self.msg_type.is_empty() || self.regex.is_some() || self.filter.is_some()
    }

    /// Whether a message's whole content is needed to decide.
    fn reads_content(&self) -> bool {
        self.regex.is_some() || self.filter.is_some()
    }
}

/// Whether a message of `msg_type` with `content` passes the type and regex filters.
fn keep(msg_type: &str, content: &[u8], want_type: &str, re: Option<&Regex>) -> bool {
    (want_type.is_empty() || msg_type == want_type)
        && re.is_none_or(|re| re.is_match(&String::from_utf8_lossy(content)))
}

/// The stored bytes of `m`'s payload (base64 decoded for binary messages).
fn payload_bytes(m: &StreamMessage) -> Vec<u8> {
    if m.encoding == "base64" {
        base64::engine::general_purpose::STANDARD
            .decode(&m.payload)
            .unwrap_or_default()
    } else {
        m.payload.as_bytes().to_vec()
    }
}

/// A recorded message as `ws.messages` lists it, vault values masked with `pairs`. A clipped
/// page item is masked within `whole` (the full message), so a value cut by the clip is
/// masked too.
fn msg_json(
    m: &StreamMessage,
    whole: Option<&StreamMessage>,
    pairs: Option<&[(String, String)]>,
) -> Value {
    let base64 = m.encoding == "base64";
    let raw = payload_bytes(m);
    let clip = raw.len();
    let data = match (pairs, whole) {
        (Some(p), Some(w)) => crate::daemon::mask_window(&payload_bytes(w), 0, clip, p),
        (Some(p), None) => crate::daemon::mask_bytes(&raw, p),
        (None, _) => raw,
    };
    let data = if base64 {
        base64::engine::general_purpose::STANDARD.encode(data)
    } else {
        String::from_utf8_lossy(&data).into_owned()
    };
    json!({
        "seq": m.seq,
        "ts": m.ts,
        "dir": m.direction,
        "type": m.msg_type,
        "size": m.size,
        "data": data,
        "base64": base64,
        "clipped": i64::try_from(clip).unwrap_or(i64::MAX) < i64::from(m.size),
        "truncated": m.truncated,
    })
}

/// The vault values `cx` must not see, when there are any.
fn mask_pairs(cx: &Cx) -> Option<Vec<(String, String)>> {
    (!cx.s.reveal_always())
        .then(|| cx.d.mask_pairs(&cx.s))
        .filter(|p| !p.is_empty())
}

fn exchange(a: &Args<'_>) -> Result<String, CallError> {
    Ok(Handle::id_of(&a.req_str("id")?, Kind::Exchange)
        .map_err(|e| CallError::usage(e.to_string()))?
        .id)
}

fn not_live(e: kage_proxy::WsSendError) -> CallError {
    CallError::not_found(e.to_string()).with_hint("kage ws ls lists the live WebSockets")
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("ws.ls", Effect::Reads)
            .doc("WebSockets the proxy is relaying right now: recorded exchange handle, URL, source tag, start time and messages so far. Inject with ws.send; hold messages with icpt.on --websocket; rewrite them with hook.add --phase ws_message.")
            .returns("map"),
        |cx: Cx, _v| async move {
            let items: Vec<serde_json::Value> = cx
                .d
                .traffic
                .websockets()
                .into_iter()
                .map(|w| {
                    json!({"x": Handle::exchange(&w.exchange_id), "url": w.url, "tag": w.tag, "started": w.started, "messages": w.messages, "live": w.live})
                })
                .collect();
            Ok(json!({"items": items, "meta": {"total": items.len()}}))
        },
    );
    r.register(
        FnDesc::new("ws.messages", Effect::Reads)
            .doc("Recorded messages of a WebSocket (live or closed) in order: seq, ts, dir (c2s = to server, s2c = to client, meta = recording-limit note), type (text, binary, meta), size, data (text, or base64 when base64=true; at most 4 KiB, clipped=true when shorter than the message: ws.message reads one whole), truncated (stored cut at 1 MiB). Vault values masked. type, regex and filter keep only matching messages of each page of rows (meta rows go): a page may hold fewer items than rows. meta {total, messages, next, scanned (rows read), errors (filter runs that failed)}: pass next as offset.")
            .arg("id", "string", "the WebSocket's exchange id or handle")
            .returns("map")
            .opts(&[
                ("offset", "int", "rows to skip (default 0)"),
                ("limit", "int", "rows (default 200, at most 200)"),
                ("dir", "string", "only c2s or s2c (meta rows stay)"),
                ("type", "string", "text or binary"),
                ("regex", "string", "only messages whose content (as UTF-8 text) matches this regex (at most 1024 bytes)"),
                ("filter", "string", "Rhai over f.ws_text, f.ws_binary, f.ws_from_client, f.url, f.host, f.path"),
            ])
            .enum_values("dir", &["c2s", "s2c"])
            .enum_values("type", &["text", "binary"]),
        |cx: Cx, v| {
            super::blocking(cx, move |cx| {
                let a = Args::new("ws.messages", &v);
                let id = exchange(&a)?;
                let offset = a.i64_or("offset", 0)?.max(0);
                let limit = a.i64_or("limit", PAGE_MAX)?.clamp(1, PAGE_MAX);
                let dir = a.str_or("dir", "");
                let filters = MsgFilters::from_args(&a)?;
                let page = cx
                    .d
                    .traffic
                    .stream_message_page_by_direction(
                        &id,
                        &dir,
                        i32::try_from(offset).unwrap_or(i32::MAX),
                        i32::try_from(limit).unwrap_or(200),
                    )
                    .map_err(proxy_err)?;
                let pairs = mask_pairs(&cx);
                // The handshake the Rhai filter sees as the flow (url, method, tag).
                let handshake = match &filters.filter {
                    Some(_) if !page.items.is_empty() => Some(cx.d.traffic.meta(&id).map_err(proxy_err)?),
                    _ => None,
                };
                let mut errors = 0u32;
                let mut items = Vec::with_capacity(page.items.len());
                for m in &page.items {
                    if filters.active() && m.direction == "meta" {
                        continue;
                    }
                    // Masking or filtering a clipped message needs the whole of it (at most
                    // 1 MiB stored).
                    let clipped = payload_bytes(m).len() < usize::try_from(m.size).unwrap_or(0);
                    let whole = if clipped && (pairs.is_some() || filters.reads_content()) {
                        cx.d.traffic.stream_message(&id, m.seq).map_err(proxy_err)?
                    } else {
                        None
                    };
                    if filters.active() {
                        // Filters see masked content: no probing for vault values.
                        let content = if filters.reads_content() {
                            let raw = payload_bytes(whole.as_ref().unwrap_or(m));
                            match &pairs {
                                Some(p) => crate::daemon::mask_bytes(&raw, p),
                                None => raw,
                            }
                        } else {
                            Vec::new()
                        };
                        if !keep(&m.msg_type, &content, &filters.msg_type, filters.regex.as_ref()) {
                            continue;
                        }
                        if let (Some(f), Some(h)) = (&filters.filter, &handshake) {
                            let input = FilterInput {
                                phase: "ws",
                                tag: &h.tag,
                                origin: "proxy",
                                method: &h.method,
                                url: &h.url,
                                req_headers: &[],
                                req_body: &[],
                                status: 0,
                                resp_headers: &[],
                                resp_body: &[],
                                ws: Some((m.direction == "c2s", m.msg_type == "binary", &content)),
                            };
                            match f.matches(&input, Some(Instant::now() + FILTER_BUDGET)) {
                                Ok(true) => {}
                                Ok(false) => continue,
                                Err(_) => {
                                    errors += 1;
                                    continue;
                                }
                            }
                        }
                    }
                    items.push(msg_json(m, whole.as_ref(), pairs.as_deref()));
                }
                let scanned = page.items.len();
                let end = offset + i64::try_from(scanned).unwrap_or(0);
                let next = (end < i64::from(page.total)).then_some(end);
                Ok(json!({"items": items, "meta": {"total": page.total, "messages": page.message_total, "next": next, "scanned": scanned, "errors": errors}}))
            })
        },
    );
    r.register(
        FnDesc::new("ws.message", Effect::Reads)
            .doc("One recorded WebSocket message whole (ws.messages clips at 4 KiB): the fields of ws.messages. Vault values masked.")
            .arg("id", "string", "the WebSocket's exchange id or handle")
            .arg("seq", "int", "the message's seq from ws.messages")
            .returns("map"),
        |cx: Cx, v| {
            super::blocking(cx, move |cx| {
                let a = Args::new("ws.message", &v);
                let id = exchange(&a)?;
                let seq = a.i64("seq")?.ok_or_else(|| CallError::usage("seq is required"))?;
                let m = cx
                    .d
                    .traffic
                    .stream_message(&id, seq)
                    .map_err(proxy_err)?
                    .ok_or_else(|| {
                        CallError::not_found(format!("no message {seq} in {}", Handle::exchange(&id)))
                    })?;
                Ok(msg_json(&m, None, mask_pairs(&cx).as_deref()))
            })
        },
    );
    r.register(
        FnDesc::new("ws.send", Effect::Sends)
            .takes_secrets()
            .doc("Injects a frame into a live WebSocket, to the server (default) or to the client. A text or binary message is recorded with the connection's messages; tamper hooks and intercept do not touch it. type ping or pong sends a control frame (payload at most 125 bytes, not recorded); type close closes both sides with code and reason. Placeholders expand.")
            .example("ws.send(\"kage://ex/1765000000-12\", \"{\\\"op\\\":\\\"subscribe\\\",\\\"id\\\":2}\")")
            .arg("id", "string", "the WebSocket's exchange id or handle")
            .opt_arg("message", "string", "text, or base64 with binary=true (a ping or pong payload: optional; close: unused)")
            .returns("map")
            .opts(&[
                ("to", "string", "server (default) or client; close ends both sides"),
                ("binary", "bool", "send a binary message; `message` is base64"),
                ("type", "string", "text, binary, ping, pong or close (default: binary with binary=true, else text)"),
                ("code", "int", "close code (default 1000): 1000-1003, 1007-1014 or 3000-4999"),
                ("reason", "string", "close reason, at most 123 bytes"),
            ])
            .enum_values("to", &["server", "client"])
            .enum_values("type", &["text", "binary", "ping", "pong", "close"]),
        |cx: Cx, v| async move {
            let a = Args::new("ws.send", &v);
            let id = exchange(&a)?;
            let to_server = match a.str_or("to", "server").as_str() {
                "server" => true,
                "client" => false,
                o => return Err(CallError::usage(format!("to must be server or client, got {o:?}"))),
            };
            let binary = a.bool("binary")?;
            let kind = a.str_or("type", if binary { "binary" } else { "text" });
            if kind == "close" {
                let (code, reason) = close_args(&a)?;
                cx.d.traffic.ws_close(&id, code, reason).map_err(not_live)?;
                return Ok(json!({"sent": 0, "to": "both", "type": "close", "code": code, "x": Handle::exchange(&id)}));
            }
            let raw = match kind.as_str() {
                "text" if binary => {
                    return Err(CallError::usage("type text takes a text message; drop binary=true"));
                }
                "text" | "binary" => a.req_str("message")?,
                "ping" | "pong" => a.str_or("message", ""),
                o => {
                    return Err(CallError::usage(format!(
                        "type must be text, binary, ping, pong or close, got {o:?}"
                    )));
                }
            };
            let content = if binary || kind == "binary" {
                base64::engine::general_purpose::STANDARD
                    .decode(raw.trim())
                    .map_err(|_| CallError::usage("binary message must be base64"))?
            } else if raw.is_empty() {
                Vec::new()
            } else {
                let cx2 = cx.clone();
                tokio::task::spawn_blocking(move || -> Result<Vec<u8>, CallError> {
                    let probes = super::expand::Probes::default();
                    let e = super::expand::expand_text(&cx2, &raw, &probes)?;
                    cx2.s.remember_secrets(&e.secrets);
                    Ok(e.text.into_bytes())
                })
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??
            };
            if kind == "ping" || kind == "pong" {
                check_control_payload(&content)?;
            }
            let len = content.len();
            if to_server {
                // Injecting toward the server is agent egress to the socket's URL (DR-1).
                let w = cx.d.traffic.websockets().into_iter().find(|w| w.exchange_id == id);
                let w = w.ok_or_else(|| not_live(kage_proxy::WsSendError::NotLive))?;
                crate::egress::check(&cx, &w.url).await?;
            }
            super::http::spend_async(&cx, 1).await?;
            match kind.as_str() {
                "ping" => cx.d.traffic.ws_control(&id, WsInject::Ping { to_server, payload: content }),
                "pong" => cx.d.traffic.ws_control(&id, WsInject::Pong { to_server, payload: content }),
                _ => cx.d.traffic.ws_send(&id, to_server, kind == "binary", content),
            }
            .map_err(not_live)?;
            Ok(json!({"sent": len, "to": if to_server { "server" } else { "client" }, "type": kind, "x": Handle::exchange(&id)}))
        },
    );
    r.register(
        FnDesc::new("ws.close", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Closes a live WebSocket on both sides with a close code (default 1000) and reason.")
            .arg("id", "string", "the WebSocket's exchange id or handle")
            .returns("map")
            .opts(&[
                ("code", "int", "close code (default 1000): 1000-1003, 1007-1014 or 3000-4999"),
                ("reason", "string", "close reason, at most 123 bytes"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("ws.close", &v);
            let id = exchange(&a)?;
            let (code, reason) = close_args(&a)?;
            cx.d.traffic.ws_close(&id, code, reason).map_err(not_live)?;
            Ok(json!({"closed": Handle::exchange(&id), "code": code}))
        },
    );
}

/// A ping or pong payload's limit (RFC 6455 §5.5), in bytes.
const CONTROL_MAX: usize = 125;

/// A close reason's limit (a control payload minus the 2-byte code), in bytes.
const CLOSE_REASON_MAX: usize = 123;

/// Whether an operator may send close `c`: the RFC 6455 codes an endpoint may send, and the
/// registered and private ranges (not 1004-1006, 1015 or unassigned).
fn valid_close_code(c: u16) -> bool {
    matches!(c, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn check_control_payload(payload: &[u8]) -> Result<(), CallError> {
    if payload.len() > CONTROL_MAX {
        return Err(CallError::usage(format!(
            "control frame payload must be at most {CONTROL_MAX} bytes"
        )));
    }
    Ok(())
}

/// `code` (default 1000) and `reason` (default empty) of a close.
fn close_args(a: &Args<'_>) -> Result<(u16, String), CallError> {
    let code = a.i64_or("code", 1000)?;
    let code = u16::try_from(code)
        .ok()
        .filter(|c| valid_close_code(*c))
        .ok_or_else(|| CallError::usage(format!("close code {code} is not allowed")))?;
    let reason = a.str_or("reason", "");
    if reason.len() > CLOSE_REASON_MAX {
        return Err(CallError::usage(format!(
            "close reason must be at most {CLOSE_REASON_MAX} bytes"
        )));
    }
    Ok((code, reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipped_messages_mask_a_value_cut_by_the_clip() {
        let pairs = vec![("SECRET".to_owned(), "«vault»".to_owned())];
        let page = StreamMessage {
            payload: "xxxSEC".into(),
            size: 12,
            ..StreamMessage::default()
        };
        let whole = StreamMessage {
            payload: "xxxSECRETyyy".into(),
            size: 12,
            ..StreamMessage::default()
        };
        let v = msg_json(&page, Some(&whole), Some(&pairs));
        assert_eq!(v["data"], "xxx«vault»");
        assert_eq!(v["clipped"], true);
        let bin = |b: &[u8]| StreamMessage {
            payload: base64::engine::general_purpose::STANDARD.encode(b),
            encoding: "base64".into(),
            size: 12,
            ..StreamMessage::default()
        };
        let v = msg_json(&bin(b"xxxSEC"), Some(&bin(b"xxxSECRETyyy")), Some(&pairs));
        let data = base64::engine::general_purpose::STANDARD
            .decode(v["data"].as_str().expect("base64 data"))
            .expect("valid base64");
        assert_eq!(data, "xxx«vault»".as_bytes());
        let v = msg_json(&whole, None, None);
        assert_eq!(
            (v["data"].as_str(), v["clipped"].as_bool()),
            (Some("xxxSECRETyyy"), Some(false))
        );
    }

    #[test]
    fn keep_filters_by_type_and_regex() {
        assert!(keep("text", b"hello", "", None));
        assert!(keep("text", b"hello", "text", None));
        assert!(!keep("binary", b"hello", "text", None));
        assert!(keep("binary", b"\x00\x01", "binary", None));
        let re = Regex::new(r"tok\w+=\d+").expect("regex");
        assert!(keep("text", b"a token=42 b", "", Some(&re)));
        assert!(!keep("text", b"a token=x b", "", Some(&re)));
        assert!(
            !keep("binary", b"token=42", "text", Some(&re)),
            "the type filter applies with a regex too"
        );
        assert!(
            keep("binary", b"\xfftoken=7", "binary", Some(&re)),
            "binary content matches as lossy UTF-8"
        );
    }

    fn filters(v: &Value) -> Result<MsgFilters, CallError> {
        MsgFilters::from_args(&Args::new("ws.messages", v))
    }

    #[test]
    fn message_filters_reject_bad_arguments() {
        let err = filters(&json!({"type": "ping"})).expect_err("bad type");
        assert!(
            err.message.contains("type must be text or binary"),
            "{}",
            err.message
        );
        let err = filters(&json!({"regex": "a("})).expect_err("bad regex");
        assert!(err.message.starts_with("regex: "), "{}", err.message);
        let err = filters(&json!({"regex": "a".repeat(REGEX_MAX + 1)})).expect_err("long regex");
        assert!(err.message.starts_with("regex: "), "{}", err.message);
        let err = filters(&json!({"filter": "f.ws_text.contains("})).expect_err("bad Rhai");
        assert!(err.message.starts_with("filter: "), "{}", err.message);
        assert!(!filters(&json!({})).expect("none").active());
        let f = filters(&json!({"type": "binary"})).expect("type only");
        assert!(f.active() && !f.reads_content());
        let f = filters(&json!({"regex": "x", "filter": "f.ws_from_client"})).expect("both");
        assert!(f.reads_content());
    }

    #[test]
    fn close_codes_and_control_payloads() {
        for (code, ok) in [
            (999, false),
            (1000, true),
            (1003, true),
            (1004, false),
            (1006, false),
            (1007, true),
            (1014, true),
            (1015, false),
            (2999, false),
            (3000, true),
            (4999, true),
            (5000, false),
        ] {
            assert_eq!(valid_close_code(code), ok, "close code {code}");
        }
        let close = |v: Value| close_args(&Args::new("ws.close", &v));
        assert_eq!(close(json!({})).expect("defaults"), (1000, String::new()));
        assert_eq!(
            close(json!({"code": 4000, "reason": "bye"})).expect("custom"),
            (4000, "bye".to_owned())
        );
        let err = close(json!({"code": 1005})).expect_err("reserved code");
        assert_eq!(err.message, "close code 1005 is not allowed");
        let err = close(json!({"code": 70000})).expect_err("out of range");
        assert_eq!(err.message, "close code 70000 is not allowed");
        assert!(close(json!({"reason": "r".repeat(123)})).is_ok());
        assert!(close(json!({"reason": "r".repeat(124)})).is_err());
        assert!(check_control_payload(&[0; 125]).is_ok());
        let err = check_control_payload(&[0; 126]).expect_err("too long");
        assert_eq!(
            err.message,
            "control frame payload must be at most 125 bytes"
        );
    }
}

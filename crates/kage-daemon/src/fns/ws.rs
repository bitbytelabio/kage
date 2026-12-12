//! `ws.*`: live WebSockets the proxy relays — list them, inject messages into them, close
//! them. Recorded messages (live or closed sockets) read through `ws.messages` and
//! `ws.message`; scripted conversations replay through `http.ws`.

use base64::Engine as _;
use kage_proxy::StreamMessage;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use crate::daemon::Cx;
use crate::util::proxy_err;

/// Messages one `ws.messages` page holds at most.
const PAGE_MAX: i64 = 200;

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
            .doc("Recorded messages of a WebSocket (live or closed) in order: seq, ts, dir (c2s = to server, s2c = to client, meta = recording-limit note), type (text, binary, meta), size, data (text, or base64 when base64=true; at most 4 KiB, clipped=true when shorter than the message: ws.message reads one whole), truncated (stored cut at 1 MiB). Vault values masked. meta {total, messages, next}: pass next as offset.")
            .arg("id", "string", "the WebSocket's exchange id or handle")
            .returns("map")
            .opts(&[
                ("offset", "int", "rows to skip (default 0)"),
                ("limit", "int", "rows (default 200, at most 200)"),
                ("dir", "string", "only c2s or s2c (meta rows stay)"),
            ])
            .enum_values("dir", &["c2s", "s2c"]),
        |cx: Cx, v| {
            super::blocking(cx, move |cx| {
                let a = Args::new("ws.messages", &v);
                let id = exchange(&a)?;
                let offset = a.i64_or("offset", 0)?.max(0);
                let limit = a.i64_or("limit", PAGE_MAX)?.clamp(1, PAGE_MAX);
                let dir = a.str_or("dir", "");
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
                let mut items = Vec::with_capacity(page.items.len());
                for m in &page.items {
                    // Masking a clipped message needs the whole of it (at most 1 MiB stored).
                    let whole = match &pairs {
                        Some(_) if payload_bytes(m).len() < usize::try_from(m.size).unwrap_or(0) => cx
                            .d
                            .traffic
                            .stream_message(&id, m.seq)
                            .map_err(proxy_err)?,
                        _ => None,
                    };
                    items.push(msg_json(m, whole.as_ref(), pairs.as_deref()));
                }
                let end = offset + i64::try_from(items.len()).unwrap_or(0);
                let next = (end < i64::from(page.total)).then_some(end);
                Ok(json!({"items": items, "meta": {"total": page.total, "messages": page.message_total, "next": next}}))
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
            .doc("Injects a message into a live WebSocket, to the server (default) or to the client. It is recorded with the connection's messages; tamper hooks and intercept do not touch it. Placeholders expand.")
            .example("ws.send(\"kage://ex/1765000000-12\", \"{\\\"op\\\":\\\"subscribe\\\",\\\"id\\\":2}\")")
            .arg("id", "string", "the WebSocket's exchange id or handle")
            .arg("message", "string", "text, or base64 with binary=true")
            .returns("map")
            .opts(&[
                ("to", "string", "server (default) or client"),
                ("binary", "bool", "send a binary message; `message` is base64"),
            ])
            .enum_values("to", &["server", "client"]),
        |cx: Cx, v| async move {
            let a = Args::new("ws.send", &v);
            let id = exchange(&a)?;
            let to_server = match a.str_or("to", "server").as_str() {
                "server" => true,
                "client" => false,
                o => return Err(CallError::usage(format!("to must be server or client, got {o:?}"))),
            };
            let binary = a.bool("binary")?;
            let raw = a.req_str("message")?;
            let content = if binary {
                base64::engine::general_purpose::STANDARD
                    .decode(raw.trim())
                    .map_err(|_| CallError::usage("binary message must be base64"))?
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
            let len = content.len();
            if to_server {
                // Injecting toward the server is agent egress to the socket's URL (DR-1).
                let w = cx.d.traffic.websockets().into_iter().find(|w| w.exchange_id == id);
                let w = w.ok_or_else(|| not_live(kage_proxy::WsSendError::NotLive))?;
                crate::egress::check(&cx, &w.url).await?;
            }
            super::http::spend_async(&cx, 1).await?;
            cx.d.traffic.ws_send(&id, to_server, binary, content).map_err(not_live)?;
            Ok(json!({"sent": len, "to": if to_server { "server" } else { "client" }, "x": Handle::exchange(&id)}))
        },
    );
    r.register(
        FnDesc::new("ws.close", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Closes a live WebSocket on both sides (close code 1000).")
            .arg("id", "string", "the WebSocket's exchange id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("ws.close", &v);
            let id = exchange(&a)?;
            cx.d.traffic.ws_close(&id).map_err(not_live)?;
            Ok(json!({"closed": Handle::exchange(&id)}))
        },
    );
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
}

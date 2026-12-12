//! `ws.*`: live WebSockets the proxy relays — list them, inject messages into them, close
//! them. Recorded messages stay readable through `history.message`; scripted conversations
//! replay through `http.ws`.

use base64::Engine as _;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::json;

use crate::daemon::Cx;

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

//! `ws.*`: live WebSockets the proxy relays — list them, inject messages into them, close
//! them. Recorded messages (live or closed sockets) read through `ws.messages` and
//! `ws.message`; scripted conversations replay through `http.ws`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use kage_engine::WsInject;
use kage_hook::{Filter, FilterInput};
use kage_proxy::{ReplayHeader, StreamMessage, Version, WsOpenRequest};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use regex::Regex;
use serde_json::{Value, json};

use super::expand::{expand_text, oast_probes};
use super::history::{VERSIONS, ex_id, version_of};
use super::http::{header_list, spend_async};
use crate::daemon::{Cx, Daemon};
use crate::util::proxy_err;

/// Messages one `ws.messages` page holds at most.
const PAGE_MAX: i64 = 1000;
/// WebSockets one session may keep open with `ws.open`.
const OWNED_MAX: usize = 32;
/// `ws.open` handshake timeout bounds, in milliseconds.
const OPEN_TIMEOUT: (i64, i64, i64) = (30_000, 1_000, 120_000);
/// Longest `ws.send --wait`, in milliseconds.
const WAIT_MAX: i64 = 30_000;
/// Request headers a handshake never copies from a recorded exchange: the WebSocket client
/// sets them, or they described the old connection.
const NOT_COPIED: [&str; 7] = [
    "connection",
    "upgrade",
    "host",
    "content-length",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
];

/// The `http(s)` form of a `ws(s)` URL (egress and persona checks read it).
pub(super) fn http_form(url: &str) -> String {
    let url = url.trim();
    match url.split_once("://") {
        Some((s, rest)) if s.eq_ignore_ascii_case("wss") => format!("https://{rest}"),
        Some((s, rest)) if s.eq_ignore_ascii_case("ws") => format!("http://{rest}"),
        _ => url.to_owned(),
    }
}

/// Recorded headers (verbatim, `false`) overridden by `set_header` lines (caller-written, `true`).
fn merge_handshake(
    recorded: Vec<(String, String)>,
    set: Vec<(String, String)>,
) -> Vec<(String, String, bool)> {
    let mut out: Vec<_> = recorded.into_iter().map(|(k, v)| (k, v, false)).collect();
    for (k, v) in set {
        out.retain(|(n, _, _)| !n.eq_ignore_ascii_case(&k));
        out.push((k, v, true));
    }
    out
}

/// A WebSocket handshake for `url` from `ws.open`/`http.ws` arguments: every request header
/// of `from` (but the client-set ones), overridden by `set_header`; placeholders expanded in
/// the URL and the `set_header` values (a recorded value is the target's text: never filled
/// in); the persona's credentials applied. Returns the expanded URL, the
/// headers and the parent exchange id (`""` without `from`).
pub(super) async fn handshake_headers(
    cx: &Cx,
    a: &Args<'_>,
    url: &str,
) -> Result<(String, Vec<ReplayHeader>, String), CallError> {
    let mut recorded: Vec<(String, String)> = Vec::new();
    let mut parent = String::new();
    if a.get("from").is_some() {
        let h = ex_id(a, "from")?;
        parent.clone_from(&h.id);
        let d = Arc::clone(&cx.d);
        // A handshake is never edited: it has one version.
        let parts = tokio::task::spawn_blocking(move || d.traffic.exchange_parts(&h.id))
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?
            .map_err(proxy_err)?;
        for (k, v) in parts
            .req_head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
        {
            let k = k.trim();
            if NOT_COPIED.contains(&k.to_ascii_lowercase().as_str()) {
                continue;
            }
            recorded.push((k.to_owned(), v.trim().to_owned()));
        }
    }
    let headers = merge_handshake(recorded, header_list(a, "set_header"));
    let probes = {
        let texts: Vec<&str> = std::iter::once(url)
            .chain(headers.iter().filter(|h| h.2).map(|(_, v, _)| v.as_str()))
            .collect();
        oast_probes(cx, &texts).await?
    };
    let (cx2, raw_url) = (cx.clone(), url.to_owned());
    let (url, mut headers) = tokio::task::spawn_blocking(
        move || -> Result<(String, Vec<(String, String)>), CallError> {
            let ex = |t: &str| -> Result<String, CallError> {
                let e = expand_text(&cx2, t, &probes)?;
                cx2.s.remember_secrets(&e.secrets);
                Ok(e.text)
            };
            let url = ex(&raw_url)?;
            let headers = headers
                .into_iter()
                .map(|(k, v, mine)| {
                    if mine {
                        ex(&v).map(|v| (k, v))
                    } else {
                        Ok((k, v))
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((url, headers))
        },
    )
    .await
    .map_err(|e| CallError::runtime(e.to_string()))??;
    if let Some(key) = a.str("persona") {
        let sessions = cx.d.traffic.sessions();
        if sessions.snapshot(&key).is_none() {
            return Err(CallError::usage(format!(
                "persona {key} not found (persona.ls lists them)"
            )));
        }
        let parsed =
            url::Url::parse(&http_form(&url)).map_err(|e| CallError::usage(format!("url: {e}")))?;
        sessions.apply_headers(&key, &parsed, &mut headers);
    }
    let headers = headers
        .into_iter()
        .map(|(name, value)| ReplayHeader { name, value })
        .collect();
    Ok((url, headers, parent))
}

/// `ws.open`'s `fingerprint`: `source` (needs `from`) or `profile:<id>`.
fn fingerprint_arg(a: &Args<'_>) -> Result<Option<String>, CallError> {
    let Some(f) = super::http::fingerprint_arg(a)? else {
        return Ok(None);
    };
    if f == "source" && a.get("from").is_none() {
        return Err(CallError::usage(
            "fingerprint source needs from (the exchange whose browser to mimic)",
        )
        .with_hint("pass from: \"<exchange-id>\" from `kage ls`"));
    }
    Ok(Some(f))
}

/// `ws.open`'s handshake `timeout` in milliseconds.
fn open_timeout(a: &Args<'_>) -> Result<u64, CallError> {
    let (default, min, max) = OPEN_TIMEOUT;
    let ms = a.i64_or("timeout", default)?;
    if !(min..=max).contains(&ms) {
        return Err(
            CallError::usage(format!("timeout must be {min} to {max} ms, got {ms}"))
                .with_hint("pass timeout in ms between 1000 and 120000"),
        );
    }
    Ok(u64::try_from(ms).unwrap_or(30_000))
}

/// `ws.close`'s `to`: both sides (`None`), the server or the client.
fn close_to(a: &Args<'_>) -> Result<Option<bool>, CallError> {
    match a.str_or("to", "both").as_str() {
        "both" => Ok(None),
        "server" => Ok(Some(true)),
        "client" => Ok(Some(false)),
        o => Err(
            CallError::usage(format!("to must be both, server or client, got {o:?}"))
                .with_hint("pass to: \"both\", \"server\" or \"client\""),
        ),
    }
}

/// What `ws.send` sends: a recorded message (`from_seq`) or the given one.
#[derive(Debug, PartialEq, Eq)]
enum SendSource {
    Recorded(i64),
    Given,
}

fn send_source(a: &Args<'_>) -> Result<SendSource, CallError> {
    let Some(seq) = a.i64("from_seq")? else {
        return Ok(SendSource::Given);
    };
    if ["message", "type", "binary"]
        .iter()
        .any(|k| a.get(k).is_some())
    {
        return Err(
            CallError::usage("from_seq replaces message, type and binary")
                .with_hint("drop message, type and binary when passing from_seq"),
        );
    }
    Ok(SendSource::Recorded(seq))
}

/// The WebSockets `session` opened that are still open, pruning closed ones.
fn owned_open(d: &Daemon, session: &str) -> usize {
    let open: HashSet<String> = d
        .traffic
        .websockets()
        .into_iter()
        .filter(|w| w.owned)
        .map(|w| w.exchange_id)
        .collect();
    let mut owned = d.ws_owned.lock().unwrap_or_else(|e| e.into_inner());
    owned.retain(|id, _| open.contains(id));
    owned.values().filter(|s| *s == session).count()
}

/// Closes the WebSockets session `session` opened (the session ended).
pub(crate) fn close_owned(d: &Daemon, session: &str) {
    let ids: Vec<String> = d
        .ws_owned
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(_, s)| *s == session)
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        let _ = d.traffic.ws_close(&id, 1001, "session closed".into(), None);
    }
}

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
        if !matches!(msg_type.as_str(), "" | "text" | "binary" | "event") {
            return Err(CallError::usage(format!(
                "type must be text, binary or event, got {msg_type:?}"
            ))
            .with_hint("pass type: \"text\", \"binary\" or \"event\""));
        }
        let regex = a
            .str("regex")
            .map(|r| {
                if r.len() > REGEX_MAX {
                    return Err(
                        CallError::usage(format!("regex: at most {REGEX_MAX} bytes"))
                            .with_hint("shorten regex to 1024 bytes or fewer"),
                    );
                }
                Regex::new(&r).map_err(|e| {
                    CallError::usage(format!("regex: {e}")).with_hint("pass a valid Rust regex")
                })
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
    clipped: bool,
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
    let mut v = json!({
        "seq": m.seq,
        "ts": m.ts,
        "dir": m.direction,
        "type": m.msg_type,
        "size": m.size,
        "data": data,
        "base64": base64,
        "clipped": clipped,
        "truncated": m.truncated,
    });
    if m.msg_type == "event" {
        v["event"] = json!(m.event);
        v["event_id"] = json!(m.event_id);
        v["retry"] = json!(m.retry);
    }
    if m.edited {
        v["edited"] = json!(true);
    }
    if m.dropped {
        v["dropped"] = json!(true);
    }
    if m.masked {
        v["masked"] = json!(true);
    }
    if !m.edited_by.is_empty() {
        v["edited_by"] = json!(m.edited_by);
    }
    v
}

/// Validates `ws.ls`'s `kind` (`ws`, `sse` or `all`).
fn ws_kind(a: &Args<'_>) -> Result<String, CallError> {
    let kind = a.str_or("kind", "ws");
    if !matches!(kind.as_str(), "ws" | "sse" | "all") {
        return Err(
            CallError::usage(format!("kind must be ws, sse or all, got {kind:?}"))
                .with_hint("pass kind: \"ws\", \"sse\" or \"all\""),
        );
    }
    Ok(kind)
}

/// The vault values `cx` must not see, when there are any.
fn mask_pairs(cx: &Cx) -> Option<Vec<(String, String)>> {
    (!cx.s.reveal_always())
        .then(|| cx.d.mask_pairs(&cx.s))
        .filter(|p| !p.is_empty())
}

/// The option that picks the version of edited messages.
const VERSION_OPT: (&str, &str, &str) = (
    "version",
    "string",
    "of edited messages: wire (default: to the server as it got them, from the server as it sent them), original (as their sender sent them) or edited (as the other side got them)",
);

/// The WebSocket `a.id` names and the version of its messages asked for.
fn exchange_version(a: &Args<'_>) -> Result<(String, Version), CallError> {
    let h = ex_id(a, "id")?;
    let version = version_of(a, &h)?;
    Ok((h.id, version))
}

fn exchange(a: &Args<'_>) -> Result<String, CallError> {
    Ok(Handle::id_of(&a.req_str("id")?, Kind::Exchange)
        .map_err(|e| CallError::usage(e.to_string()))?
        .id)
}

fn not_live(e: kage_proxy::WsSendError) -> CallError {
    match e {
        kage_proxy::WsSendError::NoClient => CallError::usage(e.to_string()),
        kage_proxy::WsSendError::NotLive => {
            CallError::not_found(e.to_string()).with_hint("kage ws ls lists the live WebSockets")
        }
    }
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("ws.open", Effect::Sends)
            .takes_secrets()
            .doc("Opens and holds a WebSocket from kaged (up to 32 per session; closes when session ends). Seeds handshake headers from from, overrides with set_header, expands placeholders and applies persona; returns {x, id, s, url, owned} (x omitted when upgrade refused).")
            .example("ws.open(\"wss://app.t.com/socket\", #{from: \"1765000000-12\"})")
            .arg("url", "string", "ws://, wss:// (or http(s)://) URL")
            .returns("map")
            .opts(&[
                ("from", "string", "exchange whose request headers seed the handshake"),
                ("set_header", "array", "handshake \"Name: value\" lines (override from)"),
                ("persona", "string", "add this persona's cookies and auth"),
                ("hooks", "bool", "run ws_message rewrite rules and tamper hooks (default false)"),
                ("fingerprint", "string", "source (browser of `from`) or profile:<id> TLS hello"),
                ("timeout", "int", "handshake timeout in ms (default 30000, range 1000-120000)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("ws.open", &v);
            let raw_url = a.req_str("url")?;
            let fingerprint = fingerprint_arg(&a)?;
            let timeout_ms = open_timeout(&a)?;
            let hooks = a.bool("hooks")?;
            // Before the handshake is built: building it creates OAST probes.
            if owned_open(&cx.d, &cx.s.id) >= OWNED_MAX {
                return Err(CallError::usage(format!(
                    "too many open WebSockets in this session ({OWNED_MAX}): close one with ws.close"
                ))
                .with_hint("list and close one with `kage ws ls` then `kage ws close ID`"));
            }
            let (url, headers, parent) = handshake_headers(&cx, &a, &raw_url).await?;
            crate::egress::check(&cx, &http_form(&url)).await?;
            spend_async(&cx, 1).await?;
            let res = cx
                .d
                .traffic
                .ws_open(WsOpenRequest {
                    url,
                    headers,
                    resolve: crate::egress::EgressGate::for_session(&cx).map(kage_intruder::gated_resolve),
                    parent_id: parent,
                    tag: cx.s.tag.clone(),
                    origin: kage_proxy::origin::REPEATER.to_owned(),
                    hooks,
                    fingerprint,
                    timeout_ms,
                })
                .await
                .map_err(|e| CallError::runtime(format!("ws: {e}")))?;
            if res.status == 101 {
                cx.d.ws_owned
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(res.exchange_id.clone(), cx.s.id.clone());
            }
            let x = (!res.exchange_id.is_empty()).then(|| Handle::exchange(&res.exchange_id));
            Ok(json!({"x": x, "id": res.exchange_id, "s": res.status, "url": res.url, "owned": true}))
        },
    );
    r.register(
        FnDesc::new("ws.ls", Effect::Reads)
            .doc("Lists live WebSockets (or all recorded sockets with all=true), newest first. Returns {items: [{x, url, tag, started, messages, live, owned, origin, kind?}], meta: {total?|next}}; pass meta.next as cursor to page.")
            .example(r#"ws.ls(#{all: true, kind: "ws", limit: 20}).items"#)
            .returns("map")
            .opts(&[
                ("all", "bool", "include recorded closed sockets (default false)"),
                ("kind", "string", "with all=true: ws (default), sse or all"),
                ("live", "bool", "live sockets only (default false)"),
                ("url", "string", "URL substring"),
                ("limit", "int", "with all=true: rows (default 200, range 1-500)"),
                ("cursor", "string", "with all=true: meta.next of previous page"),
            ])
            .enum_values("kind", &["ws", "sse", "all"]),
        |cx: Cx, v| async move {
            let a = Args::new("ws.ls", &v);
            let url = a.str_or("url", "");
            let kind = ws_kind(&a)?;
            if kind != "ws" && !a.bool("all")? {
                return Err(CallError::usage(format!("kind {kind} needs all=true"))
                    .with_hint("pass all: true to list sse or all recorded streams"));
            }
            let live_only = a.bool("live")?;
            let live = cx.d.traffic.websockets();
            if !a.bool("all")? {
                let items: Vec<Value> = live
                    .into_iter()
                    .filter(|w| url.is_empty() || kage_query::url::contains_ci(&w.url, &url))
                    .filter(|w| !live_only || w.live)
                    .map(|w| {
                        let origin = if w.owned { kage_proxy::origin::REPEATER } else { kage_proxy::origin::PROXY };
                        json!({"x": Handle::exchange(&w.exchange_id), "url": w.url, "tag": w.tag, "started": w.started, "messages": w.messages, "live": w.live, "owned": w.owned, "origin": origin})
                    })
                    .collect();
                return Ok(json!({"items": items, "meta": {"total": items.len(), "next": null}}));
            }
            let limit = usize::try_from(a.i64_or("limit", 200)?.clamp(1, 500)).unwrap_or(200);
            let cursor = a.str("cursor");
            let live_ids: HashSet<String> = live.iter().filter(|w| w.live).map(|w| w.exchange_id.clone()).collect();
            let owned: HashSet<String> = live.iter().filter(|w| w.owned).map(|w| w.exchange_id.clone()).collect();
            let d = Arc::clone(&cx.d);
            let only = live_only.then(|| live_ids.clone());
            let (rows, next) = tokio::task::spawn_blocking(move || {
                d.traffic.websocket_page(&kind, &url, only.as_ref(), cursor.as_deref(), limit)
            })
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?
            .map_err(proxy_err)?;
            let items: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    json!({"x": Handle::exchange(&r.id), "url": r.url, "tag": r.tag, "started": r.ts, "messages": r.messages, "live": live_ids.contains(&r.id), "owned": owned.contains(&r.id), "origin": r.origin, "kind": r.kind})
                })
                .collect();
            Ok(json!({"items": items, "meta": {"next": next}}))
        },
    );
    r.register(
        FnDesc::new("ws.messages", Effect::Reads)
            .doc("Lists recorded messages of a WebSocket or SSE stream in order (data clipped at 4 KiB; binary as base64 with item field base64=true; vault values masked). Returns {items: [{seq, ts, dir, type, size, data, base64, clipped, truncated, event?, event_id?, retry?, edited?, dropped?, masked?, edited_by?}], meta: {total, messages, next, scanned, errors}}; pass meta.next as offset. type, regex and filter drop non-matching rows per page.")
            .example(r#"ws.messages("kage://ex/1765000000-12", #{dir: "c2s", type: "text", limit: 50}).items"#)
            .arg("id", "string", "WebSocket exchange id or handle")
            .returns("map")
            .opts(&[
                ("offset", "int", "rows to skip (default 0)"),
                ("limit", "int", "max rows (default 1000, range 1-1000)"),
                ("dir", "string", "only c2s or s2c (meta rows stay unless filtered)"),
                VERSION_OPT,
                ("type", "string", "text, binary or event (SSE)"),
                ("regex", "string", "UTF-8 regex match (at most 1024 bytes)"),
                ("filter", "string", "Rhai over f.ws_text, f.ws_binary, f.ws_from_client, f.url, f.host, f.path"),
            ])
            .enum_values("dir", &["c2s", "s2c"])
            .enum_values("type", &["text", "binary", "event"])
            .enum_values("version", VERSIONS),
        |cx: Cx, v| {
            super::blocking(cx, move |cx| {
                let a = Args::new("ws.messages", &v);
                let (id, version) = exchange_version(&a)?;
                let offset = a.i64_or("offset", 0)?.max(0);
                let limit = a.i64_or("limit", PAGE_MAX)?.clamp(1, PAGE_MAX);
                let dir = a.str_or("dir", "");
                let filters = MsgFilters::from_args(&a)?;
                let page = cx
                    .d
                    .traffic
                    .stream_message_page_at(
                        &id,
                        &dir,
                        version,
                        i32::try_from(offset).unwrap_or(i32::MAX),
                        i32::try_from(limit).unwrap_or(1000),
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
                        cx.d.traffic.stream_message_at(&id, m.seq, version).map_err(proxy_err)?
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
                                origin: &h.origin,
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
                    items.push(msg_json(m, whole.as_ref(), pairs.as_deref(), clipped));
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
            .doc("Returns one recorded WebSocket message whole (ws.messages clips data at 4 KiB; vault values masked).")
            .example(r#"ws.message("kage://ex/1765000000-12", 1).data"#)
            .arg("id", "string", "WebSocket exchange id or handle")
            .arg("seq", "int", "message seq from ws.messages")
            .opts(&[VERSION_OPT])
            .enum_values("version", VERSIONS)
            .returns("map"),
        |cx: Cx, v| {
            super::blocking(cx, move |cx| {
                let a = Args::new("ws.message", &v);
                let (id, version) = exchange_version(&a)?;
                let seq = a.i64("seq")?.ok_or_else(|| {
                    CallError::usage("seq is required")
                        .with_hint("get seq values from `kage ws messages ID`")
                })?;
                let m = cx
                    .d
                    .traffic
                    .stream_message_at(&id, seq, version)
                    .map_err(proxy_err)?
                    .ok_or_else(|| {
                        CallError::not_found(format!("no message {seq} in {}", Handle::exchange(&id)))
                            .with_hint("list messages with `kage ws messages ID`")
                    })?;
                Ok(msg_json(&m, None, mask_pairs(&cx).as_deref(), false))
            })
        },
    );
    r.register(
        FnDesc::new("ws.send", Effect::Sends)
            .takes_secrets()
            .doc("Injects a frame into a live WebSocket (server by default) and records text/binary frames. from_seq resends a recorded frame, wait returns the first reply as reply, ping/pong take ≤ 125-byte payloads (unrecorded), and close ends both sides; placeholders expand on text/ping/pong.")
            .example("ws.send(\"kage://ex/1765000000-12\", \"{\\\"op\\\":\\\"subscribe\\\",\\\"id\\\":2}\", #{wait: 2000})")
            .arg("id", "string", "WebSocket exchange id or handle")
            .opt_arg("message", "string", "text, or base64 with binary=true (optional for ping/pong; unused for close)")
            .returns("map")
            .opts(&[
                ("to", "string", "server (default) or client; close ends both sides"),
                ("binary", "bool", "send a binary message; message is base64 (default false)"),
                ("type", "string", "text, binary, ping, pong or close (default: binary if binary=true, else text)"),
                ("code", "int", "close code (default 1000): 1000-1003, 1007-1014 or 3000-4999"),
                ("reason", "string", "close reason, at most 123 bytes"),
                ("from_seq", "int", "resend this recorded seq (replaces message, type and binary)"),
                ("wait", "int", "ms to wait for a reply (default 0, range 0-30000)"),
            ])
            .enum_values("to", &["server", "client"])
            .enum_values("type", &["text", "binary", "ping", "pong", "close"]),
        |cx: Cx, v| async move {
            let a = Args::new("ws.send", &v);
            let id = exchange(&a)?;
            let source = send_source(&a)?;
            let wait = a.i64_or("wait", 0)?;
            if !(0..=WAIT_MAX).contains(&wait) {
                return Err(CallError::usage(format!("wait must be 0 to {WAIT_MAX} ms"))
                    .with_hint("pass wait in ms between 0 and 30000"));
            }
            let recorded = match source {
                SendSource::Recorded(seq) => {
                    let (d, rid) = (Arc::clone(&cx.d), id.clone());
                    let m = tokio::task::spawn_blocking(move || d.traffic.stream_message(&rid, seq))
                        .await
                        .map_err(|e| CallError::runtime(e.to_string()))?
                        .map_err(proxy_err)?
                        .filter(|m| m.direction != "meta")
                        .ok_or_else(|| {
                            CallError::not_found(format!("no message {seq} in {}", Handle::exchange(&id)))
                                .with_hint("list seq values with `kage ws messages ID`")
                        })?;
                    Some(m)
                }
                SendSource::Given => None,
            };
            let default_to = match &recorded {
                Some(m) if m.direction == "s2c" => "client",
                _ => "server",
            };
            let to_server = match a.str_or("to", default_to).as_str() {
                "server" => true,
                "client" => false,
                o => {
                    return Err(CallError::usage(format!("to must be server or client, got {o:?}"))
                        .with_hint("pass to: \"server\" or \"client\""));
                }
            };
            if let Some(m) = recorded {
                let binary = m.msg_type == "binary";
                let content = payload_bytes(&m);
                return send_and_wait(&cx, &id, to_server, if binary { "binary" } else { "text" }, content, wait).await;
            }
            let binary = a.bool("binary")?;
            let kind = a.str_or("type", if binary { "binary" } else { "text" });
            if kind == "close" {
                let (code, reason) = close_args(&a)?;
                cx.d.traffic.ws_close(&id, code, reason, None).map_err(not_live)?;
                return Ok(json!({"sent": 0, "to": "both", "type": "close", "code": code, "x": Handle::exchange(&id)}));
            }
            let raw = match kind.as_str() {
                "text" if binary => {
                    return Err(CallError::usage("type text takes a text message; drop binary=true")
                        .with_hint("drop binary=true or set type: \"binary\""));
                }
                "text" | "binary" => a.req_text("message")?,
                "ping" | "pong" => a.str_or("message", ""),
                o => {
                    return Err(CallError::usage(format!(
                        "type must be text, binary, ping, pong or close, got {o:?}"
                    ))
                    .with_hint("pass type: \"text\", \"binary\", \"ping\", \"pong\" or \"close\""));
                }
            };
            // A socket that is gone fails before its message creates OAST probes.
            if !cx.d.traffic.websockets().iter().any(|w| w.exchange_id == id) {
                return Err(not_live(kage_proxy::WsSendError::NotLive));
            }
            let content = if binary || kind == "binary" {
                base64::engine::general_purpose::STANDARD
                    .decode(raw.trim())
                    .map_err(|_| {
                        CallError::usage("binary message must be base64")
                            .with_hint("pass valid base64 or drop binary=true")
                    })?
            } else if raw.is_empty() {
                Vec::new()
            } else {
                let probes = oast_probes(&cx, &[&raw]).await?;
                let cx2 = cx.clone();
                tokio::task::spawn_blocking(move || -> Result<Vec<u8>, CallError> {
                    let e = expand_text(&cx2, &raw, &probes)?;
                    cx2.s.remember_secrets(&e.secrets);
                    Ok(e.text.into_bytes())
                })
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??
            };
            if kind == "ping" || kind == "pong" {
                check_control_payload(&content)?;
            }
            send_and_wait(&cx, &id, to_server, &kind, content, wait).await
        },
    );
    r.register(
        FnDesc::new("ws.close", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Closes a live WebSocket with code (default 1000) and reason on both sides, or to server/client only. Returns {closed, code, to}.")
            .example(r#"ws.close("kage://ex/1765000000-12", #{code: 1000, reason: "done"})"#)
            .arg("id", "string", "WebSocket exchange id or handle")
            .returns("map")
            .opts(&[
                ("code", "int", "close code (default 1000): 1000-1003, 1007-1014 or 3000-4999"),
                ("reason", "string", "close reason, at most 123 bytes"),
                ("to", "string", "both (default), server or client"),
            ])
            .enum_values("to", &["both", "server", "client"]),
        |cx: Cx, v| async move {
            let a = Args::new("ws.close", &v);
            let id = exchange(&a)?;
            let (code, reason) = close_args(&a)?;
            let to = close_to(&a)?;
            cx.d.traffic.ws_close(&id, code, reason, to).map_err(not_live)?;
            let side = match to {
                None => "both",
                Some(true) => "server",
                Some(false) => "client",
            };
            Ok(json!({"closed": Handle::exchange(&id), "code": code, "to": side}))
        },
    );
}

/// Sends one frame (`kind`: text, binary, ping or pong) into socket `id`, then, with `wait`,
/// waits that many ms for the first message back from the other side.
async fn send_and_wait(
    cx: &Cx,
    id: &str,
    to_server: bool,
    kind: &str,
    content: Vec<u8>,
    wait: i64,
) -> Result<Value, CallError> {
    let len = content.len();
    if to_server {
        // Injecting toward the server is agent egress to the socket's URL (DR-1).
        let w =
            cx.d.traffic
                .websockets()
                .into_iter()
                .find(|w| w.exchange_id == id);
        let w = w.ok_or_else(|| not_live(kage_proxy::WsSendError::NotLive))?;
        crate::egress::check(cx, &http_form(&w.url)).await?;
    }
    let base = if wait > 0 {
        let (d, rid) = (Arc::clone(&cx.d), id.to_owned());
        tokio::task::spawn_blocking(move || d.traffic.stream_info(&rid))
            .await
            .map_err(|e| CallError::runtime(e.to_string()))?
            .map_err(proxy_err)?
            .0
    } else {
        0
    };
    spend_async(cx, 1).await?;
    match kind {
        "ping" => cx.d.traffic.ws_control(
            id,
            WsInject::Ping {
                to_server,
                payload: content,
            },
        ),
        "pong" => cx.d.traffic.ws_control(
            id,
            WsInject::Pong {
                to_server,
                payload: content,
            },
        ),
        _ => {
            cx.d.traffic
                .ws_send(id, to_server, kind == "binary", content)
        }
    }
    .map_err(not_live)?;
    let mut out = json!({"sent": len, "to": if to_server { "server" } else { "client" }, "type": kind, "x": Handle::exchange(id)});
    if wait > 0 {
        let back = if to_server { "s2c" } else { "c2s" };
        let reply = wait_reply(
            cx,
            id,
            base,
            back,
            Duration::from_millis(u64::try_from(wait).unwrap_or(0)),
        )
        .await?;
        out["reply"] = reply.map_or(Value::Null, |m| {
            msg_json(&m, None, mask_pairs(cx).as_deref(), false)
        });
    }
    Ok(out)
}

/// The first message in direction `dir` recorded at or after row `from` of socket `id`,
/// within `wait`.
async fn wait_reply(
    cx: &Cx,
    id: &str,
    from: i32,
    dir: &'static str,
    wait: Duration,
) -> Result<Option<StreamMessage>, CallError> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut next = from;
    loop {
        let (d, rid) = (Arc::clone(&cx.d), id.to_owned());
        let (page, _) =
            tokio::task::spawn_blocking(move || d.traffic.stream_messages(&rid, next, 50))
                .await
                .map_err(|e| CallError::runtime(e.to_string()))?
                .map_err(proxy_err)?;
        next += i32::try_from(page.len()).unwrap_or(0);
        if let Some(m) = page.into_iter().find(|m| m.direction == dir) {
            // A clipped page row: read it whole.
            if payload_bytes(&m).len() < usize::try_from(m.size).unwrap_or(0) {
                let (d, rid, seq) = (Arc::clone(&cx.d), id.to_owned(), m.seq);
                let whole =
                    tokio::task::spawn_blocking(move || d.traffic.stream_message(&rid, seq))
                        .await
                        .map_err(|e| CallError::runtime(e.to_string()))?
                        .map_err(proxy_err)?;
                return Ok(whole.or(Some(m)));
            }
            return Ok(Some(m));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(
            Duration::from_millis(100)
                .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
        )
        .await;
    }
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
        ))
        .with_hint("trim the ping/pong payload to 125 bytes or fewer"));
    }
    Ok(())
}

/// `code` (default 1000) and `reason` (default empty) of a close.
fn close_args(a: &Args<'_>) -> Result<(u16, String), CallError> {
    let code = a.i64_or("code", 1000)?;
    let code = u16::try_from(code)
        .ok()
        .filter(|c| valid_close_code(*c))
        .ok_or_else(|| {
            CallError::usage(format!("close code {code} is not allowed"))
                .with_hint("use 1000-1003, 1007-1014 or 3000-4999")
        })?;
    let reason = a.str_or("reason", "");
    if reason.len() > CLOSE_REASON_MAX {
        return Err(CallError::usage(format!(
            "close reason must be at most {CLOSE_REASON_MAX} bytes"
        ))
        .with_hint("trim reason to 123 bytes or fewer"));
    }
    Ok((code, reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_handshake_headers_stay_verbatim() {
        let owned = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        let merged = merge_handshake(
            vec![owned("Referer", "{{secret:k}}"), owned("X-A", "old")],
            vec![owned("x-a", "{{oast}}")],
        );
        assert_eq!(
            merged,
            [
                ("Referer".to_owned(), "{{secret:k}}".to_owned(), false),
                ("x-a".to_owned(), "{{oast}}".to_owned(), true),
            ]
        );
    }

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
        let v = msg_json(&page, Some(&whole), Some(&pairs), true);
        assert_eq!(v["data"], "xxx«vault»");
        assert_eq!(v["clipped"], true);
        let bin = |b: &[u8]| StreamMessage {
            payload: base64::engine::general_purpose::STANDARD.encode(b),
            encoding: "base64".into(),
            size: 12,
            ..StreamMessage::default()
        };
        let v = msg_json(
            &bin(b"xxxSEC"),
            Some(&bin(b"xxxSECRETyyy")),
            Some(&pairs),
            true,
        );
        let data = base64::engine::general_purpose::STANDARD
            .decode(v["data"].as_str().expect("base64 data"))
            .expect("valid base64");
        assert_eq!(data, "xxx«vault»".as_bytes());
        let v = msg_json(&whole, None, None, false);
        assert_eq!(
            (v["data"].as_str(), v["clipped"].as_bool()),
            (Some("xxxSECRETyyy"), Some(false))
        );
        assert!(
            v.get("event").is_none(),
            "only SSE events carry event fields"
        );
        // A >1 MiB storage-truncated message fetched whole via ws.message is NOT clipped.
        let truncated_whole = StreamMessage {
            payload: "x".repeat(16),
            size: 2_000_000,
            truncated: true,
            ..StreamMessage::default()
        };
        let v = msg_json(&truncated_whole, None, None, false);
        assert_eq!(v["clipped"], false);
        assert_eq!(v["truncated"], true);
        let ev = StreamMessage {
            msg_type: "event".into(),
            event: "tick".into(),
            event_id: "7".into(),
            retry: 3000,
            payload: "SECRET".into(),
            size: 6,
            ..StreamMessage::default()
        };
        let v = msg_json(&ev, None, Some(&pairs), false);
        assert_eq!(
            (&v["event"], &v["event_id"], &v["retry"], &v["data"]),
            (&json!("tick"), &json!("7"), &json!(3000), &json!("«vault»"))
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
            err.message.contains("type must be text, binary or event"),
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
        assert!(
            filters(&json!({"type": "event"}))
                .expect("SSE events")
                .active()
        );
        let f = filters(&json!({"type": "binary"})).expect("type only");
        assert!(f.active() && !f.reads_content());
        let f = filters(&json!({"regex": "x", "filter": "f.ws_from_client"})).expect("both");
        assert!(f.reads_content());
    }

    #[test]
    fn send_from_seq_conflicts_with_message() {
        let source = |v: Value| send_source(&Args::new("ws.send", &v));
        assert_eq!(
            source(json!({"from_seq": 3})).expect("seq"),
            SendSource::Recorded(3)
        );
        assert_eq!(
            source(json!({"message": "hi"})).expect("given"),
            SendSource::Given
        );
        for v in [
            json!({"from_seq": 3, "message": "hi"}),
            json!({"from_seq": 3, "type": "text"}),
            json!({"from_seq": 3, "binary": true}),
        ] {
            assert_eq!(
                source(v.clone()).expect_err("conflict").message,
                "from_seq replaces message, type and binary",
                "{v}"
            );
        }
    }

    #[test]
    fn close_to_values() {
        let to = |v: Value| close_to(&Args::new("ws.close", &v));
        assert_eq!(to(json!({})).expect("default"), None);
        assert_eq!(to(json!({"to": "both"})).expect("both"), None);
        assert_eq!(to(json!({"to": "server"})).expect("server"), Some(true));
        assert_eq!(to(json!({"to": "client"})).expect("client"), Some(false));
        assert!(to(json!({"to": "peer"})).is_err());
    }

    #[test]
    fn open_args_validate_timeout_and_fingerprint() {
        let timeout = |v: Value| open_timeout(&Args::new("ws.open", &v));
        assert_eq!(timeout(json!({})).expect("default"), 30_000);
        assert_eq!(timeout(json!({"timeout": 1000})).expect("min"), 1000);
        assert!(timeout(json!({"timeout": 999})).is_err());
        assert!(timeout(json!({"timeout": 120_001})).is_err());
        let fp = |v: Value| fingerprint_arg(&Args::new("ws.open", &v));
        assert_eq!(fp(json!({})).expect("none"), None);
        assert_eq!(
            fp(json!({"fingerprint": "profile:chrome"})).expect("profile"),
            Some("profile:chrome".to_owned())
        );
        assert_eq!(
            fp(json!({"fingerprint": "source", "from": "1-1"})).expect("source"),
            Some("source".to_owned())
        );
        assert_eq!(
            fp(json!({"fingerprint": "source"}))
                .expect_err("no from")
                .message,
            "fingerprint source needs from (the exchange whose browser to mimic)"
        );
        assert_eq!(
            fp(json!({"fingerprint": "chrome"}))
                .expect_err("bad")
                .message,
            "fingerprint must be source or profile:<id>"
        );
        assert_eq!(http_form("WSS://a.test/x"), "https://a.test/x");
        assert_eq!(http_form("ws://a.test"), "http://a.test");
        assert_eq!(http_form("https://a.test"), "https://a.test");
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

    #[test]
    fn ws_ls_kind_rejects_invalid_values() {
        for ok in [
            json!({}),
            json!({"kind": "ws"}),
            json!({"kind": "sse"}),
            json!({"kind": "all"}),
        ] {
            assert!(ws_kind(&Args::new("ws.ls", &ok)).is_ok(), "{ok}");
        }
        let err = ws_kind(&Args::new("ws.ls", &json!({"kind": "bogus"}))).expect_err("bogus");
        assert_eq!(err.code, "usage");
        assert!(
            err.message.contains("kind must be ws, sse or all"),
            "{}",
            err.message
        );
    }

    #[tokio::test]
    async fn ws_send_accepts_empty_message_and_ws_messages_filter_uses_handshake_origin() {
        let td = super::super::http::test_support::TestDaemon::new("ws-empty-and-origin");
        // Empty string message passes `req_text` validation and reaches the NotLive check
        // (whereas `req_str` previously failed with "missing argument `message`").
        let err = td
            .call("ws.send", json!({"id": "1-1", "message": ""}))
            .await
            .expect_err("not live socket");
        assert_eq!(err.code, "not_found", "got {err:?}");
        let err_missing = td
            .call("ws.send", json!({"id": "1-1"}))
            .await
            .expect_err("missing message");
        assert_eq!(err_missing.code, "usage", "got {err_missing:?}");

        // Record a WebSocket exchange with `origin = "repeater"` and one text message.
        let ex_id = td
            .cx
            .d
            .traffic
            .record_raw(kage_proxy::RawExchange {
                method: "GET".into(),
                url: "wss://target.test/socket".into(),
                status: 101,
                origin: kage_proxy::origin::REPEATER.into(),
                ..kage_proxy::RawExchange::default()
            })
            .expect("record ws");
        let conn = rusqlite::Connection::open(td.data.join("_index/index.sqlite"))
            .expect("open traffic index");
        conn.execute(
            "INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated) \
             VALUES(?1,1,1,'c2s',1,'','',0,5,?2,NULL,0)",
            rusqlite::params![&ex_id, &b"hello"[..]],
        )
        .expect("insert ws msg");

        let matched = td
            .call(
                "ws.messages",
                json!({"id": ex_id, "filter": "f.origin == \"repeater\""}),
            )
            .await
            .expect("ws.messages repeater");
        assert_eq!(
            matched["items"].as_array().map(Vec::len),
            Some(1),
            "{matched}"
        );

        let mismatched = td
            .call(
                "ws.messages",
                json!({"id": ex_id, "filter": "f.origin == \"proxy\""}),
            )
            .await
            .expect("ws.messages proxy");
        assert_eq!(
            mismatched["items"].as_array().map(Vec::len),
            Some(0),
            "{mismatched}"
        );
    }
}

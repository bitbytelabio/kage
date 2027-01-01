//! `tap.*`: live Rhai filters over recorded traffic. Every exchange the proxy records (and
//! every replay, intruder row, …) runs through each tap's filter; a match emits a `tap` event
//! to its session (`kage watch --type tap`). Taps live in memory and end with their session.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use kage_hook::{Filter, FilterInput};
use kage_proxy::{BodySide, ExchangeEvent};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::Handle;
use serde_json::{Value, json};

use crate::daemon::{Cx, Daemon};
use crate::util::now;

/// Most body bytes a tap event carries.
const TAP_BODY: u64 = 1 << 20;

/// Matches one tap reports per minute before it counts the rest as suppressed.
const DEFAULT_PER_MINUTE: u64 = 120;
/// How long one filter may run on one exchange.
const FILTER_BUDGET: Duration = Duration::from_millis(50);
/// Exchanges a tap step evaluates at most (the rest are counted as skipped).
pub(crate) const MAX_PENDING: usize = 5000;

pub(crate) struct Tap {
    id: u64,
    session: String,
    name: String,
    filter: Filter,
    per_minute: u64,
    /// Unix minute and matches reported in it.
    window: (i64, u64),
    matched: u64,
    suppressed: u64,
    errors: u64,
    created: i64,
}

#[derive(Default)]
pub(crate) struct Taps {
    list: Mutex<Vec<Tap>>,
    next: AtomicU64,
}

impl Taps {
    pub(crate) fn is_empty(&self) -> bool {
        self.list
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Drops a closed session's taps.
    pub(crate) fn forget(&self, session: &str) {
        self.list
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|t| t.session != session);
    }
}

fn tap_json(t: &Tap) -> Value {
    json!({"id": t.id, "name": t.name, "filter": t.filter.source(), "session": t.session, "per_minute": t.per_minute, "matched": t.matched, "suppressed": t.suppressed, "errors": t.errors, "created": t.created})
}

pub(crate) fn pairs(head: &str) -> Vec<(String, String)> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

/// Runs every tap over `events` (on the blocking pool) and emits their matches.
pub(crate) async fn step(d: &std::sync::Arc<Daemon>, events: Vec<ExchangeEvent>) {
    if events.is_empty() || d.taps.is_empty() {
        return;
    }
    let d2 = std::sync::Arc::clone(d);
    let _ = tokio::task::spawn_blocking(move || run(&d2, &events)).await;
}

/// Per-session redacted and vault-masked view of one recorded exchange event.
struct SessionView {
    url: String,
    host: String,
    req_headers: Vec<(String, String)>,
    resp_headers: Vec<(String, String)>,
    req_body: Vec<u8>,
    resp_body: Vec<u8>,
}

fn run(d: &Daemon, events: &[ExchangeEvent]) {
    let (filters, bodies): (Vec<(u64, String, Filter)>, bool) = {
        let list = d.taps.list.lock().unwrap_or_else(|e| e.into_inner());
        let f: Vec<(u64, String, Filter)> = list
            .iter()
            .map(|t| (t.id, t.session.clone(), t.filter.clone()))
            .collect();
        let bodies = f.iter().any(|(_, _, f)| f.reads_bodies());
        (f, bodies)
    };
    if filters.is_empty() {
        return;
    }
    for ev in events {
        let parts = d.traffic.exchange_parts(&ev.id).ok();
        let raw_req_head = parts.as_ref().map_or("", |p| p.req_head.as_str());
        let raw_resp_head = parts.as_ref().map_or("", |p| p.resp_head.as_str());
        let body = |side| {
            if bodies {
                d.traffic
                    .read_body(&ev.id, side, true, 0, TAP_BODY)
                    .map(|b| b.data)
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        };
        let (raw_req_body, raw_resp_body) = (body(BodySide::Req), body(BodySide::Resp));
        let mut views: std::collections::HashMap<String, Option<SessionView>> =
            std::collections::HashMap::new();
        for (id, session_id, f) in &filters {
            let view = views.entry(session_id.clone()).or_insert_with(|| {
                let sess = d.sessions.resolve(session_id)?;
                if sess.expires_at() <= now() {
                    return None;
                }
                if sess.reveal_always() {
                    return Some(SessionView {
                        url: ev.url.clone(),
                        host: ev.host.clone(),
                        req_headers: pairs(raw_req_head),
                        resp_headers: pairs(raw_resp_head),
                        req_body: raw_req_body.clone(),
                        resp_body: raw_resp_body.clone(),
                    });
                }
                let mask = d.mask_pairs(&sess);
                let red_req = kage_view::redact_head(raw_req_head);
                let red_resp = kage_view::redact_head(raw_resp_head);
                let (url, host, req_headers, resp_headers, req_body, resp_body) = if mask.is_empty()
                {
                    (
                        ev.url.clone(),
                        ev.host.clone(),
                        pairs(&red_req),
                        pairs(&red_resp),
                        raw_req_body.clone(),
                        raw_resp_body.clone(),
                    )
                } else {
                    (
                        crate::daemon::mask_text_with_url(&ev.url, &mask),
                        crate::daemon::mask_text(&ev.host, &mask),
                        pairs(&crate::daemon::mask_text(&red_req, &mask)),
                        pairs(&crate::daemon::mask_text(&red_resp, &mask)),
                        if bodies {
                            crate::daemon::mask_bytes(&raw_req_body, &mask)
                        } else {
                            Vec::new()
                        },
                        if bodies {
                            crate::daemon::mask_bytes(&raw_resp_body, &mask)
                        } else {
                            Vec::new()
                        },
                    )
                };
                Some(SessionView {
                    url,
                    host,
                    req_headers,
                    resp_headers,
                    req_body,
                    resp_body,
                })
            });
            let Some(view) = view.as_ref() else {
                continue;
            };
            let input = FilterInput {
                phase: "response",
                tag: &ev.tag,
                origin: &ev.origin,
                method: &ev.method,
                url: &view.url,
                req_headers: &view.req_headers,
                req_body: &view.req_body,
                status: i64::from(ev.status),
                resp_headers: &view.resp_headers,
                resp_body: &view.resp_body,
                ws: None,
            };
            let res = f.matches(&input, Some(Instant::now() + FILTER_BUDGET));
            let mut list = d.taps.list.lock().unwrap_or_else(|e| e.into_inner());
            let Some(t) = list.iter_mut().find(|t| t.id == *id) else {
                continue;
            };
            match res {
                Ok(true) => {}
                Ok(false) => continue,
                Err(_) => {
                    t.errors += 1;
                    continue;
                }
            }
            t.matched += 1;
            let minute = now() / 60;
            if t.window.0 != minute {
                t.window = (minute, 0);
            }
            if t.window.1 >= t.per_minute {
                t.suppressed += 1;
                continue;
            }
            t.window.1 += 1;
            let (session, name) = (t.session.clone(), t.name.clone());
            drop(list);
            let rules = d.scope.rules();
            let inside = !rules.has_includes() || rules.url_in(&ev.url);
            d.events.emit(
                "tap",
                &session,
                &format!("tap={name} {} {} {} → {}", Handle::exchange(&ev.id), ev.method, view.url, ev.status),
                json!({"tap": id, "name": name, "x": Handle::exchange(&ev.id), "method": ev.method, "url": view.url, "status": ev.status, "host": view.host, "origin": ev.origin, "scope": if inside { "in" } else { "out" }}),
            );
        }
    }
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("tap.add", Effect::Mutates)
            .doc("Adds a live Rhai filter over recorded traffic that emits `tap` events to this session (`kage watch --type tap`). Sees `f` (method, url, host, path, query, status, content_type, origin, tag, req_headers, resp_headers; req_body/resp_body ≤ 1 MiB loaded only when referenced) with a 50 ms budget and the hook stdlib. Taps end with the session. Returns the tap map.")
            .example("tap.add(\"f.status >= 500 || f.resp_body.contains(\\\"Traceback\\\")\", #{name: \"errors\"})")
            .arg("filter", "string", "Rhai expression or fn filter(f)")
            .returns("map")
            .opts(&[
                ("name", "string", "label in events (default tap-<id>)"),
                ("per_minute", "int", "events/min before suppressing (1-10000, default 120)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("tap.add", &v);
            let src = a.req_str("filter")?;
            let filter = Filter::compile(&src).map_err(|e| {
                CallError::usage(format!("filter: {e}"))
                    .with_hint("pass a Rhai expression over `f`, e.g. f.status >= 500")
            })?;
            let id = cx.d.taps.next.fetch_add(1, Ordering::Relaxed) + 1;
            let t = Tap {
                id,
                session: cx.s.id.clone(),
                name: a.str("name").unwrap_or_else(|| format!("tap-{id}")),
                filter,
                per_minute: u64::try_from(a.i64_or("per_minute", DEFAULT_PER_MINUTE as i64)?.clamp(1, 10_000)).unwrap_or(DEFAULT_PER_MINUTE),
                window: (0, 0),
                matched: 0,
                suppressed: 0,
                errors: 0,
                created: now(),
            };
            let out = tap_json(&t);
            cx.d.taps.list.lock().unwrap_or_else(|e| e.into_inner()).push(t);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("tap.ls", Effect::Reads)
            .doc("Lists live taps across all sessions with matched, suppressed, and error counts. Returns {items, meta: {total}}.")
            .example(r#"tap.ls().items"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            let items: Vec<Value> =
                cx.d.taps
                    .list
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .map(tap_json)
                    .collect();
            Ok(json!({"items": items, "meta": {"total": items.len()}}))
        },
    );
    r.register(
        FnDesc::new("tap.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Removes a live tap by id. Returns {removed}.")
            .example(r#"tap.rm(1)"#)
            .arg("id", "int", "tap id")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("tap.rm", &v);
            let id = u64::try_from(a.i64("id")?.ok_or_else(|| {
                CallError::usage("tap.rm: missing argument `id`")
                    .with_hint("list ids with: kage tap ls")
            })?)
            .map_err(|_| {
                CallError::usage("bad tap id")
                    .with_hint("pass a non-negative integer id from kage tap ls")
            })?;
            let mut list = cx.d.taps.list.lock().unwrap_or_else(|e| e.into_inner());
            let before = list.len();
            list.retain(|t| t.id != id);
            if list.len() == before {
                return Err(CallError::not_found(format!("no tap {id}")).with_hint("kage tap ls"));
            }
            Ok(json!({"removed": id}))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tap_redacts_credential_headers_and_masks_vault_secrets_unless_reveal_always() {
        let td = super::super::http::test_support::TestDaemon::new("tap-mask");
        let secret = "sk_live_tap_secret_88";
        let raw_bearer = "raw_bearer_xyz_12345";
        td.cx
            .d
            .vault
            .secret_set(None, "token", "tap_tok", secret.as_bytes(), &json!({}))
            .expect("secret");
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "never".into());

        let url = format!("https://tap.test/api?k={secret}");
        let ex_id = td
            .cx
            .d
            .traffic
            .record_raw(kage_proxy::RawExchange {
                method: "POST".into(),
                url: url.clone(),
                request_headers: vec![
                    ("Host".into(), "tap.test".into()),
                    ("Authorization".into(), format!("Bearer {raw_bearer}")),
                    ("X-Api".into(), secret.into()),
                ],
                request_body: format!("body={secret}").into_bytes(),
                response_headers: vec![("Set-Cookie".into(), "sid=cookie_secret_999".into())],
                response_body: format!("resp={secret}").into_bytes(),
                status: 200,
                ..kage_proxy::RawExchange::default()
            })
            .expect("record raw");

        // Register probing taps on the vault.reveal=never session.
        let t_auth = td
            .call(
                "tap.add",
                json!({"filter": format!(r#"f.req_headers.get("authorization").contains("{raw_bearer}")"#), "name": "probe_auth"}),
            )
            .await
            .expect("tap auth")["id"]
            .as_u64()
            .unwrap();
        let t_req = td
            .call(
                "tap.add",
                json!({"filter": format!(r#"f.req_body.contains("{secret}")"#), "name": "probe_req"}),
            )
            .await
            .expect("tap req")["id"]
            .as_u64()
            .unwrap();
        let t_resp = td
            .call(
                "tap.add",
                json!({"filter": format!(r#"f.resp_body.contains("{secret}")"#), "name": "probe_resp"}),
            )
            .await
            .expect("tap resp")["id"]
            .as_u64()
            .unwrap();
        let t_url = td
            .call(
                "tap.add",
                json!({"filter": format!(r#"f.url.contains("{secret}")"#), "name": "probe_url"}),
            )
            .await
            .expect("tap url")["id"]
            .as_u64()
            .unwrap();
        let t_hdr = td
            .call(
                "tap.add",
                json!({"filter": format!(r#"f.req_headers.get("x-api").contains("{secret}")"#), "name": "probe_hdr"}),
            )
            .await
            .expect("tap hdr")["id"]
            .as_u64()
            .unwrap();
        let t_ok = td
            .call(
                "tap.add",
                json!({"filter": r#"f.method == "POST""#, "name": "ok_post"}),
            )
            .await
            .expect("tap ok")["id"]
            .as_u64()
            .unwrap();

        // Register a tap on a second session with vault.reveal=always.
        let (rev_sess, _) = td
            .cx
            .d
            .sessions
            .open(crate::sessions::OpenReq {
                name: "rev".into(),
                ..crate::sessions::OpenReq::default()
            })
            .expect("rev session");
        rev_sess
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());
        let mut rev_cx = td.cx.clone();
        rev_cx.s = rev_sess;
        let t_rev = td
            .cx
            .d
            .registry()
            .call(
                rev_cx,
                "tap.add",
                json!({"filter": format!(r#"f.req_body.contains("{secret}") && f.req_headers.get("authorization").contains("{raw_bearer}")"#), "name": "rev_ok"}),
            )
            .await
            .expect("tap rev")["id"]
            .as_u64()
            .unwrap();

        let base_seq = td.cx.d.traffic.last_event_seq().expect("seq");
        let ev = ExchangeEvent {
            id: ex_id,
            host: "tap.test".into(),
            method: "POST".into(),
            url,
            status: 200,
            ..ExchangeEvent::default()
        };
        run(&td.cx.d, std::slice::from_ref(&ev));

        let matched = |id: u64| {
            td.cx
                .d
                .taps
                .list
                .lock()
                .unwrap()
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.matched)
                .unwrap()
        };
        assert_eq!(matched(t_auth), 0, "Authorization header must be redacted");
        assert_eq!(matched(t_req), 0, "req_body vault secret must be masked");
        assert_eq!(matched(t_resp), 0, "resp_body vault secret must be masked");
        assert_eq!(matched(t_url), 0, "url vault secret must be masked");
        assert_eq!(
            matched(t_hdr),
            0,
            "custom header vault secret must be masked"
        );
        assert_eq!(matched(t_ok), 1, "benign filter must match");
        assert_eq!(
            matched(t_rev),
            1,
            "reveal=always session sees unmasked/unredacted"
        );

        // The emitted tap event for the non-revealing session must carry a masked URL.
        let events = td.cx.d.traffic.events_after(base_seq, 50).expect("events");
        let ok_ev = events
            .iter()
            .find(|e| e.kind == "tap" && e.session == td.cx.s.id)
            .expect("tap event for ok_post");
        assert!(
            !ok_ev.line.contains(secret),
            "tap event line leaked secret: {}",
            ok_ev.line
        );
        assert!(
            !ok_ev.json.contains(secret),
            "tap event json leaked secret: {}",
            ok_ev.json
        );
        assert!(ok_ev.json.contains("‹"), "{}", ok_ev.json);

        // Closing the session causes its taps to be skipped even if left in the list.
        td.cx.d.sessions.close(&td.cx.s.id);
        run(&td.cx.d, std::slice::from_ref(&ev));
        assert_eq!(matched(t_ok), 1, "closed session tap must be skipped");
    }
}

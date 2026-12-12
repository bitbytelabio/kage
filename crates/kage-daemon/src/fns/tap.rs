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

fn run(d: &Daemon, events: &[ExchangeEvent]) {
    let (filters, bodies): (Vec<(u64, Filter)>, bool) = {
        let list = d.taps.list.lock().unwrap_or_else(|e| e.into_inner());
        let f: Vec<(u64, Filter)> = list.iter().map(|t| (t.id, t.filter.clone())).collect();
        let bodies = f.iter().any(|(_, f)| f.reads_bodies());
        (f, bodies)
    };
    for ev in events {
        let parts = d.traffic.exchange_parts(&ev.id).ok();
        let (req_head, resp_head) = parts
            .as_ref()
            .map(|p| (pairs(&p.req_head), pairs(&p.resp_head)))
            .unwrap_or_default();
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
        let (req_body, resp_body) = (body(BodySide::Req), body(BodySide::Resp));
        let input = FilterInput {
            phase: "response",
            tag: &ev.tag,
            origin: &ev.origin,
            method: &ev.method,
            url: &ev.url,
            req_headers: &req_head,
            req_body: &req_body,
            status: i64::from(ev.status),
            resp_headers: &resp_head,
            resp_body: &resp_body,
            ws: None,
        };
        for (id, f) in &filters {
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
                &format!("tap={name} {} {} {} → {}", Handle::exchange(&ev.id), ev.method, ev.url, ev.status),
                json!({"tap": id, "name": name, "x": Handle::exchange(&ev.id), "method": ev.method, "url": ev.url, "status": ev.status, "host": ev.host, "origin": ev.origin, "scope": if inside { "in" } else { "out" }}),
            );
        }
    }
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("tap.add", Effect::Mutates)
            .doc("Adds a live Rhai filter over recorded traffic: each new exchange (proxied, replayed, intruder…) that the filter returns true for emits a `tap` event to this session (kage watch --type tap). The filter sees `f` (f.method, f.url, f.host, f.path, f.query, f.status, f.content_type, f.origin, f.tag, f.req_headers, f.resp_headers; f.req_body/f.resp_body are loaded only when the source mentions them) and the hook stdlib. Taps end with the session.")
            .example("tap.add(\"f.status >= 500 || f.resp_body.contains(\\\"Traceback\\\")\", #{name: \"errors\"})")
            .arg("filter", "string", "Rhai expression or fn filter(f)")
            .returns("map")
            .opts(&[
                ("name", "string", "label in events (default tap-<id>)"),
                ("per_minute", "int", "events per minute before the rest are only counted (default 120)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("tap.add", &v);
            let src = a.req_str("filter")?;
            let filter = Filter::compile(&src).map_err(|e| CallError::usage(format!("filter: {e}")))?;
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
            .doc("Live taps of every session with their match, suppressed and error counts.")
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
            .doc("Removes a tap.")
            .arg("id", "int", "tap id")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("tap.rm", &v);
            let id = u64::try_from(
                a.i64("id")?
                    .ok_or_else(|| CallError::usage("tap.rm: missing argument `id`"))?,
            )
            .map_err(|_| CallError::usage("bad tap id"))?;
            let mut list = cx.d.taps.list.lock().unwrap_or_else(|e| e.into_inner());
            let before = list.len();
            list.retain(|t| t.id != id);
            if list.len() == before {
                return Err(CallError::not_found(format!("no tap {id}")));
            }
            Ok(json!({"removed": id}))
        },
    );
}

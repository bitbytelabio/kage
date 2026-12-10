//! `oast.*`: out-of-band probes on the project's Interactsh session.

use std::time::{Duration, Instant};

use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use super::expand::token;
use crate::daemon::{Cx, Daemon};

/// Polls once, stores hits and emits their events; returns the new hits as JSON.
pub(crate) async fn poll_and_emit(d: &std::sync::Arc<Daemon>) -> Result<Vec<Value>, CallError> {
    let traffic = std::sync::Arc::clone(&d.traffic);
    let hits = d
        .oast
        .poll(move |nonce| {
            traffic
                .find_exchanges_containing(nonce, 1)
                .ok()
                .and_then(|v| v.into_iter().next())
                .map(|m| m.id)
                .unwrap_or_default()
        })
        .await?;
    let mut out = Vec::new();
    for h in hits {
        if h.purpose == "mail" {
            crate::fns::mail::ingest_oast_hit(d, &h);
            continue;
        }
        let corr = if h.exchange.is_empty() {
            String::new()
        } else {
            format!(" correlated={}", Handle::exchange(&h.exchange))
        };
        d.events.emit(
            "oast",
            &h.session,
            &format!("{} {} from={}{corr}{}", Handle::new(Kind::Oast, &h.nonce), h.protocol, if h.remote.is_empty() { "?" } else { &h.remote }, if h.label.is_empty() { String::new() } else { format!(" label={}", h.label) }),
            json!({"probe": h.nonce, "protocol": h.protocol, "from": h.remote, "exchange": h.exchange, "label": h.label}),
        );
        out.push(h.json());
    }
    Ok(out)
}

fn nonce_of(raw: &str) -> Result<String, CallError> {
    Ok(Handle::id_of(raw, Kind::Oast)
        .map_err(|e| CallError::usage(e.to_string()))?
        .id
        .to_ascii_lowercase())
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("oast.new", Effect::Mutates)
            .doc("A new out-of-band probe domain on the project's Interactsh session (server: config oast.server; token: secret oast.token). Hits arrive as `oast` events, correlated to the exchange that carried the nonce. `{{oast}}` in any sent request does this automatically.")
            .returns("map")
            .opts(&[("label", "string", "a label shown with hits")]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.new", &v);
            let t = token(&cx).await;
            let (nonce, domain) = cx.d.oast.probe(&a.str_or("label", ""), &cx.s.id, "probe", t).await?;
            Ok(json!({"probe": Handle::new(Kind::Oast, &nonce).to_string(), "domain": domain, "nonce": nonce}))
        },
    );
    r.register(
        FnDesc::new("oast.poll", Effect::Reads)
            .doc("Polls now and returns the hits of a probe (or of every probe). With `wait`, keeps polling up to that many seconds until a hit arrives; still nothing → {pending: true} (CLI exit 5, not a failure).")
            .opt_arg("probe", "string", "kage://oast/<nonce> or nonce")
            .returns("map")
            .opts(&[("wait", "int", "seconds to wait for a hit (≤ 55)"), ("after", "int", "only hits with id > after")]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.poll", &v);
            let nonce = a.str("probe").map(|p| nonce_of(&p)).transpose()?;
            let after = a.i64_or("after", 0)?;
            let wait = Duration::from_secs(u64::try_from(a.i64_or("wait", 0)?.clamp(0, 55)).unwrap_or(0));
            let deadline = Instant::now() + wait;
            loop {
                poll_and_emit(&cx.d).await?;
                let hits = cx.d.oast.hits(nonce.as_deref(), after, 200)?;
                let hits: Vec<_> = hits.iter().filter(|h| h.purpose == "probe").map(super::super::oast::Hit::json).collect();
                if !hits.is_empty() || Instant::now() >= deadline {
                    let mut out = json!({"items": hits, "meta": {"total": hits.len()}});
                    if hits.is_empty() && !wait.is_zero() {
                        out["pending"] = json!(true);
                        out["state"] = json!("waiting");
                    }
                    return Ok(out);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        },
    );
    r.register(
        FnDesc::new("oast.ls", Effect::Reads)
            .doc("Probes, newest first, with hit counts.")
            .returns("map")
            .opts(&[("limit", "int", "rows (default 50)")]),
        |cx: Cx, v| async move {
            let a = Args::new("oast.ls", &v);
            let items =
                cx.d.oast
                    .probes(usize::try_from(a.i64_or("limit", 50)?.clamp(1, 1000)).unwrap_or(50))?;
            Ok(json!({"items": items}))
        },
    );
}

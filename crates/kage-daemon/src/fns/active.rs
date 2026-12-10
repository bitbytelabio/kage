//! Active scanning primitives and the built-in checks: `scan.points` lists a recorded
//! request's insertion points, `scan.probe` sends it with a payload written into one point (or
//! with a replaced body) and returns the response; the built-in checks (`job start scan
//! --builtin`) are Rhai scripts over those two, shipped in `kage-scan`.

use std::time::Duration;

use kage_proxy::ReplayMode;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use super::http::{SendOpts, build_draft, send_draft};
use crate::daemon::Cx;

/// Response body bytes a probe returns to the check.
const MAX_PROBE_BODY: usize = 256 * 1024;

/// The raw HTTP/1 request of exchange `ex` and its draft.
fn base(cx: &Cx, ex: &str) -> Result<(super::http::Draft, String), CallError> {
    let v = json!({"from": ex});
    let d = build_draft(cx, &Args::new("scan.probe", &v))?;
    let (raw, _) = super::jobs::raw_request(&d)?;
    Ok((d, raw))
}

/// Replaces the body of a raw request (fixing `Content-Length`, optionally `Content-Type`).
fn with_body(raw: &str, body: &str, content_type: Option<&str>) -> String {
    let (head, _) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let mut out = String::with_capacity(head.len() + body.len() + 64);
    for (i, line) in head.split("\r\n").enumerate() {
        let name = line
            .split_once(':')
            .map(|(n, _)| n.trim().to_ascii_lowercase());
        let drop = i > 0
            && (matches!(
                name.as_deref(),
                Some("content-length" | "transfer-encoding")
            ) || (content_type.is_some() && name.as_deref() == Some("content-type")));
        if !drop {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    if let Some(ct) = content_type {
        out.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    out.push_str(body);
    out
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("scan.points", Effect::Reads)
            .doc("Insertion points of a recorded request: path ids, query, injectable headers, cookies, form, JSON leaves, multipart fields and nested JSON/base64-JSON values, as {id, kind, name, value}. Feed an id to scan.probe.")
            .arg("ex", "string", "exchange id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("scan.points", &v);
                let (_, raw) = base(&cx, &a.req_str("ex")?)?;
                let items: Vec<Value> = kage_intruder::insertion_points(&raw)
                    .into_iter()
                    .map(|p| {
                        let value: String = p.value.chars().take(200).collect();
                        json!({"id": p.id, "kind": p.kind, "name": p.name, "value": value})
                    })
                    .collect();
                Ok(json!({"items": items, "meta": {"total": items.len()}}))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("scan.probe", Effect::Sends)
            .doc("Re-sends a recorded request with `payload` written into insertion point `point` (encoded for its place unless raw=true; empty point = unchanged), or with its body replaced (body, content_type). Recorded as origin scanner (hidden from site map and passive scan); placeholders such as {{oast}} expand, so blind hits correlate to the probe. Returns {status, ms, len, headers, body (≤ 256 KiB), x}.")
            .example("let r = scan.probe(ex.id, \"query:id\", \"'\"); r.status")
            .arg("ex", "string", "exchange id or handle")
            .opt_arg("point", "string", "insertion point id from scan.points (empty: none)")
            .opt_arg("payload", "string", "the payload")
            .returns("map")
            .opts(&[
                ("raw", "bool", "write the payload as is"),
                ("body", "string", "replace the whole body instead"),
                ("content_type", "string", "with body: the new Content-Type"),
                ("persona", "string", "send as this persona"),
                ("timeout", "int", "seconds (default 30)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("scan.probe", &v);
            let ex = a.req_str("ex")?;
            let point = a.str_or("point", "");
            let payload = a.str_or("payload", "");
            let raw_mode = a.bool("raw")?;
            let body = a.str("body");
            let ct = a.str("content_type");
            let persona = a.str("persona").or_else(|| cx.persona.as_deref().map(str::to_owned));
            let timeout = Duration::from_secs(u64::try_from(a.i64_or("timeout", 30)?.clamp(1, 300)).unwrap_or(30));
            let cx2 = cx.clone();
            let (mut draft, raw) = tokio::task::spawn_blocking(move || base(&cx2, &ex))
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??;
            // Placeholders ({{oast}}, {{secret:…}}) expand before the payload is encoded into its
            // place, or `{` `}` would be percent-encoded and never recognised.
            let payload = if payload.contains("{{") {
                let probes = super::expand::oast_probes(&cx, &[&payload]).await?;
                let e = super::expand::expand_text(&cx, &payload, &probes)?;
                cx.s.remember_secrets(&e.secrets);
                e.text
            } else {
                payload
            };
            let mutated = match (&body, point.is_empty()) {
                (Some(b), _) => with_body(&raw, b, ct.as_deref()),
                (None, true) => raw,
                (None, false) => kage_intruder::insert_payload(&raw, &point, &payload, raw_mode).map_err(CallError::usage)?,
            };
            draft.raw = Some(mutated);
            let (r, _, url) = send_draft(
                &cx,
                draft,
                SendOpts {
                    persona,
                    mode: ReplayMode::Raw,
                    http: None,
                    hooks: false,
                    origin: kage_proxy::origin::SCANNER.to_owned(),
                    timeout,
                    rps: None,
                },
            )
            .await?;
            let body = String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_PROBE_BODY)]).into_owned();
            let headers: Vec<Value> = r.headers.iter().take(100).map(|h| json!([h.name, h.value])).collect();
            Ok(json!({
                "status": r.status,
                "ms": r.duration_ms,
                "len": r.body.len(),
                "headers": headers,
                "body": body,
                "x": r.exchange_id,
                "url": url,
            }))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_replacement_fixes_length_and_type() {
        let raw = "POST /a HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let out = with_body(raw, "<x/>", Some("application/xml"));
        assert_eq!(
            out,
            "POST /a HTTP/1.1\r\nHost: h\r\nContent-Type: application/xml\r\nContent-Length: 4\r\n\r\n<x/>"
        );
        let keep = with_body("GET / HTTP/1.1\r\nHost: h\r\n\r\n", "ab", None);
        assert!(keep.ends_with("Content-Length: 2\r\n\r\nab"), "{keep}");
    }
}

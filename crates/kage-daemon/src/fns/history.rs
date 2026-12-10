//! `history.*`: the read path over recorded traffic.

use std::sync::Arc;

use kage_proxy::{BodySide, ExchangeMeta, PageQuery, ScopeFilter, SiteMapQuery};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{
    ExchangeView, Handle, HeadersMode, Kind, PartView, ViewOptions, parse_range, render_exchange,
};
use serde_json::{Map, Value, json};

use super::blocking;
use crate::daemon::Cx;
use crate::util::{parse_since, proxy_err};

/// Body bytes a script message carries.
const MESSAGE_BODY: u64 = 1 << 20;
/// Body bytes `--grep` searches.
const GREP_BODY: u64 = 4 << 20;

/// The compact agent row of an exchange.
pub(crate) fn row(m: &ExchangeMeta) -> Value {
    let mut o = Map::new();
    o.insert("id".into(), json!(m.id));
    o.insert("t".into(), json!(m.ts));
    o.insert("m".into(), json!(m.method));
    o.insert("url".into(), json!(m.url));
    o.insert("s".into(), json!(m.status));
    if !m.content_type.is_empty() {
        o.insert("ct".into(), json!(m.content_type));
    }
    o.insert("len".into(), json!(m.resp_len));
    o.insert("o".into(), json!(m.origin));
    if !m.tag.is_empty() {
        o.insert("tag".into(), json!(m.tag));
    }
    if !m.parent_id.is_empty() {
        o.insert("parent".into(), json!(m.parent_id));
    }
    Value::Object(o)
}

/// An exchange id from an id or `kage://ex/…` handle.
pub(crate) fn ex_id(a: &Args<'_>, key: &str) -> Result<Handle, CallError> {
    let raw = a.req_str(key)?;
    let h = Handle::id_of(&raw, Kind::Exchange).map_err(|e| CallError::usage(e.to_string()))?;
    if h.project.is_some() {
        return Err(CallError::usage(
            "project handles (kage://@proj/…) need `kage link` (read through that project's daemon)",
        ));
    }
    Ok(h)
}

fn scope_of(cx: &Cx, a: &Args<'_>) -> Result<ScopeFilter, CallError> {
    match a.str("scope") {
        Some(s) => ScopeFilter::parse(&s)
            .ok_or_else(|| CallError::usage(format!("scope must be in, out or all, got {s:?}"))),
        None => Ok(cx.s.scope_view()),
    }
}

pub(super) fn page_query(cx: &Cx, a: &Args<'_>) -> Result<PageQuery, CallError> {
    Ok(PageQuery {
        host: a.str_or("host", ""),
        method: a.str_or("method", ""),
        status: a.str_or("status", ""),
        path: a.str_or("path", ""),
        query: a.str_or("text", ""),
        body: a.str_or("body", ""),
        origin: a.str_or("origin", ""),
        tag: a.str_or("tag", ""),
        since: parse_since(&a.str_or("since", ""))?,
        exclude_probes: a.bool("exclude_probes")?,
        scope: scope_of(cx, a)?,
        ..PageQuery::default()
    })
}

fn meta_json(p: &kage_proxy::ListPage) -> Value {
    let mut m = json!({"total": p.total, "hidden": p.hidden, "scope": p.scope});
    if !p.hidden_hosts.is_empty() {
        m["hidden_hosts"] = json!(p.hidden_hosts);
    }
    if let Some(n) = &p.next {
        m["next"] = json!(n);
    }
    m
}

fn status_of(head: &str) -> i64 {
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn headers_of(head: &str) -> Vec<Value> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| json!([k.trim(), v.trim()]))
        .collect()
}

fn side_of(a: &Args<'_>, h: &Handle) -> Result<BodySide, CallError> {
    if let Some(p) = a.str("part") {
        return BodySide::parse(&p).ok_or_else(|| CallError::usage("part must be req or resp"));
    }
    Ok(h.sub
        .first()
        .and_then(|p| BodySide::parse(p))
        .unwrap_or(BodySide::Resp))
}

fn snippet(text: &str, needle: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let at = lower.find(&needle.to_lowercase())?;
    let mut start = at.saturating_sub(60);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (at + needle.len() + 60).min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    Some(text[start..end].replace(['\n', '\r'], " "))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("history.ls", Effect::Reads)
            .doc("List recorded exchanges, newest first, as compact rows (id, t, m, url, s, ct, len, o, tag) plus meta {total, hidden, hidden_hosts, next, scope}. Out-of-scope traffic is hidden by default (the session's scope view); meta.hidden says how much. Pass meta.next as `cursor` for the next page: new traffic never shifts later pages.")
            .returns("Page")
            .example(r#"history.ls(#{host: "app.t.com", status: "2xx", since: "10m", limit: 20})"#)
            .opts(&[
                ("host", "string", "host substring"),
                ("method", "string", "exact method"),
                ("status", "string", "200 or 2xx"),
                ("path", "string", "URL template substring"),
                ("text", "string", "id, URL, method, content type or body text (FTS)"),
                ("body", "string", "body text (FTS, ≥ 3 chars)"),
                ("origin", "string", "proxy, repeater, intruder, authz, macro, import, api"),
                ("tag", "string", "exact source tag (agent-<session>, profile-<name>)"),
                ("since", "string", "unix seconds or an age like 10m"),
                ("limit", "int", "rows per page (default 20, max 500)"),
                ("cursor", "string", "meta.next of the previous page"),
                ("scope", "string", "in (default view), out or all"),
                ("exclude_probes", "bool", "hide intruder, authz, sequencer and scanner probes"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.ls", &v);
                let q = page_query(&cx, &a)?;
                let limit = usize::try_from(a.i64_or("limit", 20)?.clamp(1, 500)).unwrap_or(20);
                let page = cx
                    .d
                    .traffic
                    .list(&q, a.str("cursor").as_deref(), limit)
                    .map_err(proxy_err)?;
                Ok(json!({"items": page.rows.iter().map(row).collect::<Vec<_>>(), "meta": meta_json(&page)}))
            })
        },
    );

    r.register(
        FnDesc::new("history.get", Effect::Reads)
            .doc("One exchange's metadata. Fetching by id is never hidden by the scope view; `scope` says whether it is in scope.")
            .arg("id", "string", "exchange id or kage://ex/ handle")
            .returns("Exchange"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.get", &v);
                let h = ex_id(&a, "id")?;
                let m = cx.d.traffic.meta(&h.id).map_err(proxy_err)?;
                let mut out = row(&m);
                out["host"] = json!(m.host);
                if let Some(inside) = cx.d.traffic.exchange_in_scope(&h.id).map_err(proxy_err)? {
                    out["scope"] = json!(if inside { "in" } else { "out" });
                }
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("history.show", Effect::Reads)
            .doc("The clipped text view of an exchange: a `#` summary line, then each side in an untrusted fence. Bodies are content-decoded, JSON is pretty-printed, credentials are redacted, lines are wrapped at 512 bytes. Never hidden by scope.")
            .arg("id", "string", "exchange id or handle (kage://ex/<id>/resp?range=A:B)")
            .returns("map")
            .opts(&[
                ("part", "string", "req, resp or both (default both)"),
                ("grep", "string", "regex: print only matching lines (with line numbers)"),
                ("context", "int", "context lines around grep matches (default 2)"),
                ("range", "string", "A:B byte range of the body (pages through big bodies)"),
                ("max", "int", "body bytes shown per side (default 2048, max 65536)"),
                ("headers", "string", "all (default), key or none"),
                ("raw", "bool", "do not undo Content-Encoding"),
                ("reveal", "bool", "show credential headers unredacted"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.show", &v);
                let h = ex_id(&a, "id")?;
                let parts = cx.d.traffic.exchange_parts(&h.id).map_err(proxy_err)?;
                let max = usize::try_from(a.i64_or("max", kage_view::DEFAULT_CLIP as i64)?.clamp(1, kage_view::MAX_CLIP as i64)).unwrap_or(kage_view::DEFAULT_CLIP);
                let grep = match a.str("grep") {
                    Some(g) => Some(regex::Regex::new(&g).map_err(|e| CallError::usage(format!("grep: {e}")))?),
                    None => None,
                };
                let range = match a.str("range") {
                    Some(r) => Some(parse_range(&r).ok_or_else(|| CallError::usage("range must be A:B, A: or :B"))?),
                    None => h.range,
                };
                let which = a.str("part").or_else(|| h.sub.first().cloned()).unwrap_or_else(|| "both".to_owned());
                let sides: Vec<BodySide> = match which.as_str() {
                    "both" | "" => vec![BodySide::Req, BodySide::Resp],
                    other => vec![BodySide::parse(other).ok_or_else(|| CallError::usage("part must be req, resp or both"))?],
                };
                let decode = !a.bool("raw")?;
                let mut view = ExchangeView {
                    id: h.id.clone(),
                    method: parts.meta.method.clone(),
                    url: parts.meta.url.clone(),
                    status: parts.meta.status,
                    scope_out: cx.d.traffic.exchange_in_scope(&h.id).map_err(proxy_err)? == Some(false),
                    req: None,
                    resp: None,
                };
                for side in sides {
                    let (off, len) = match (range, &grep) {
                        (Some(r), _) => r,
                        (None, Some(_)) => (0, GREP_BODY),
                        (None, None) => (0, max as u64),
                    };
                    let body = cx.d.traffic.read_body(&h.id, side, decode, off, if len == 0 { max as u64 } else { len }).map_err(proxy_err)?;
                    let head = match side {
                        BodySide::Req => parts.req_head.clone(),
                        BodySide::Resp => parts.resp_head.clone(),
                    };
                    let binary = body.binary.then(|| {
                        format!("[binary {}, {} bytes; read with: kage show {} --part {} --raw --range 0:256 or ReadBlob]",
                            if body.content_type.is_empty() { "application/octet-stream" } else { &body.content_type },
                            body.total, Handle::exchange(&h.id), if side == BodySide::Req { "req" } else { "resp" })
                    });
                    let pv = PartView {
                        head,
                        body: body.data,
                        body_total: body.total,
                        body_offset: body.offset,
                        binary,
                    };
                    match side {
                        BodySide::Req => view.req = Some(pv),
                        BodySide::Resp => view.resp = Some(pv),
                    }
                }
                let headers = match a.str("headers").as_deref() {
                    None | Some("all") => HeadersMode::All,
                    Some("key") => HeadersMode::Key,
                    Some("none") => HeadersMode::None,
                    Some(o) => return Err(CallError::usage(format!("headers must be all, key or none, got {o:?}"))),
                };
                let opts = ViewOptions {
                    max,
                    grep,
                    context: usize::try_from(a.i64_or("context", 2)?.clamp(0, 50)).unwrap_or(2),
                    headers,
                    reveal: a.bool("reveal")?,
                };
                Ok(json!({"text": masked(&cx, render_exchange(&view, &opts))}))
            })
        },
    );

    r.register(
        FnDesc::new("history.message", Effect::Reads)
            .doc("One side of an exchange for scripts: head, headers [[name, value]], status, decoded body (≤ 1 MiB), body_total. Unredacted.")
            .arg("id", "string", "exchange id or handle")
            .opt_arg("part", "string", "req or resp (default resp)")
            .returns("Message"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.message", &v);
                let h = ex_id(&a, "id")?;
                let side = side_of(&a, &h)?;
                let parts = cx.d.traffic.exchange_parts(&h.id).map_err(proxy_err)?;
                let head = match side {
                    BodySide::Req => parts.req_head,
                    BodySide::Resp => parts.resp_head,
                };
                let body = cx.d.traffic.read_body(&h.id, side, true, 0, MESSAGE_BODY).map_err(proxy_err)?;
                Ok(json!({
                    "id": h.id,
                    "part": if side == BodySide::Req { "req" } else { "resp" },
                    "status": if side == BodySide::Resp { status_of(&head) } else { 0 },
                    "headers": headers_of(&head),
                    "head": head,
                    "body": String::from_utf8_lossy(&body.data),
                    "body_total": body.total,
                    "truncated": (body.data.len() as u64) < body.total,
                    "binary": body.binary,
                }))
            })
        },
    );

    r.register(
        FnDesc::new("history.request", Effect::Reads)
            .doc("An exchange's request as an editable Request {method, url, headers, body, parent} (Host is taken from the URL when sent).")
            .arg("id", "string", "exchange id or handle")
            .returns("Request"),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.request", &v);
                let h = ex_id(&a, "id")?;
                let parts = cx.d.traffic.exchange_parts(&h.id).map_err(proxy_err)?;
                let headers: Vec<Value> = headers_of(&parts.req_head)
                    .into_iter()
                    .filter(|h| !h[0].as_str().is_some_and(|k| k.eq_ignore_ascii_case("host")))
                    .collect();
                let body = cx.d.traffic.read_body(&h.id, BodySide::Req, false, 0, 0).map_err(proxy_err)?;
                Ok(json!({
                    "method": parts.meta.method,
                    "url": parts.meta.url,
                    "headers": headers,
                    "body": if cx.exec { String::from_utf8_lossy(&body.data).into_owned() } else { masked(&cx, String::from_utf8_lossy(&body.data).into_owned()) },
                    "parent": h.id,
                }))
            })
        },
    );

    r.register(
        FnDesc::new("history.body", Effect::Reads)
            .doc("A byte range of a body (content-decoded unless raw): {data, offset, total, binary}.")
            .arg("id", "string", "exchange id or handle")
            .returns("map")
            .opts(&[
                ("part", "string", "req or resp (default resp)"),
                ("range", "string", "A:B"),
                ("raw", "bool", "do not undo Content-Encoding"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.body", &v);
                let h = ex_id(&a, "id")?;
                let side = side_of(&a, &h)?;
                let (off, len) = match a.str("range") {
                    Some(r) => parse_range(&r).ok_or_else(|| CallError::usage("range must be A:B"))?,
                    None => h.range.unwrap_or((0, MESSAGE_BODY)),
                };
                let b = cx.d.traffic.read_body(&h.id, side, !a.bool("raw")?, off, if len == 0 { MESSAGE_BODY } else { len }).map_err(proxy_err)?;
                Ok(json!({"data": masked(&cx, String::from_utf8_lossy(&b.data).into_owned()), "offset": b.offset, "total": b.total, "binary": b.binary}))
            })
        },
    );

    r.register(
        FnDesc::new("history.search", Effect::Reads)
            .doc("Full-text search (trigram FTS over URLs, heads and bodies) returning rows with a snippet around the first match.")
            .arg("text", "string", "at least 3 characters")
            .returns("Page")
            .opts(&[
                ("in", "string", "req, resp or any (default any): where the snippet comes from"),
                ("limit", "int", "rows (default 20)"),
                ("cursor", "string", "meta.next of the previous page"),
                ("scope", "string", "in (default view), out or all"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.search", &v);
                let text = a.req_str("text")?;
                if text.chars().count() < 3 {
                    return Err(CallError::usage("search text needs at least 3 characters"));
                }
                let q = PageQuery {
                    body: text.clone(),
                    scope: scope_of(&cx, &a)?,
                    ..PageQuery::default()
                };
                let limit = usize::try_from(a.i64_or("limit", 20)?.clamp(1, 200)).unwrap_or(20);
                let page = cx.d.traffic.list(&q, a.str("cursor").as_deref(), limit).map_err(proxy_err)?;
                let where_ = a.str_or("in", "any");
                let mut items = Vec::with_capacity(page.rows.len());
                for m in &page.rows {
                    let mut r = row(m);
                    let mut found = None;
                    let sides: &[BodySide] = match where_.as_str() {
                        "req" => &[BodySide::Req],
                        "resp" => &[BodySide::Resp],
                        _ => &[BodySide::Resp, BodySide::Req],
                    };
                    for side in sides {
                        if let Ok(b) = cx.d.traffic.read_body(&m.id, *side, true, 0, MESSAGE_BODY)
                            && let Some(s) = snippet(&String::from_utf8_lossy(&b.data), &text)
                        {
                            found = Some((side, s));
                            break;
                        }
                    }
                    if found.is_none()
                        && let Ok(p) = cx.d.traffic.exchange_parts(&m.id)
                    {
                        found = snippet(&p.req_head, &text)
                            .map(|s| (&BodySide::Req, s))
                            .or_else(|| snippet(&p.resp_head, &text).map(|s| (&BodySide::Resp, s)));
                    }
                    if let Some((side, s)) = found {
                        r["in"] = json!(if *side == BodySide::Req { "req" } else { "resp" });
                        r["snip"] = json!(kage_view::one_line(&s, 400));
                    }
                    items.push(r);
                }
                Ok(json!({"items": items, "meta": meta_json(&page)}))
            })
        },
    );

    r.register(
        FnDesc::new("history.map", Effect::Reads)
            .doc("Site map: hosts, directories and endpoints (URL templates) with methods, statuses, parameter names and counts. Intruder and authz probes are left out; out-of-scope hosts are hidden by the scope view.")
            .returns("map")
            .opts(&[
                ("host", "string", "host substring"),
                ("prefix", "string", "path prefix of directories/endpoints"),
                ("scope", "string", "in (default view), out or all"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("history.map", &v);
                let map = cx
                    .d
                    .traffic
                    .sitemap(&SiteMapQuery {
                        host: a.str_or("host", ""),
                        ..SiteMapQuery::default()
                    })
                    .map_err(proxy_err)?;
                let view = scope_of(&cx, &a)?;
                let rules = Arc::new(cx.d.scope.rules());
                let active = rules.has_includes() && view != ScopeFilter::All;
                let prefix = a.str_or("prefix", "");
                let mut hidden_hosts: Vec<String> = Vec::new();
                let mut nodes = Vec::new();
                for n in map.nodes {
                    if active {
                        let inside = match rules.host_verdict(&n.host) {
                            kage_scope::HostVerdict::In => true,
                            kage_scope::HostVerdict::Out => false,
                            kage_scope::HostVerdict::Mixed => n.kind == "host"
                                || rules.url_in(&format!("https://{}{}", n.host, n.path))
                                || rules.url_in(&format!("http://{}{}", n.host, n.path)),
                        };
                        let keep = if view == ScopeFilter::In { inside } else { !inside };
                        if !keep {
                            if n.kind == "host" && hidden_hosts.len() < 50 {
                                hidden_hosts.push(n.host.clone());
                            }
                            continue;
                        }
                    }
                    if !prefix.is_empty() && n.kind != "host" && !n.path.starts_with(&prefix) {
                        continue;
                    }
                    let mut o = json!({"k": n.kind, "key": n.key, "n": n.count});
                    if !n.methods.is_empty() {
                        o["m"] = json!(n.methods);
                    }
                    if !n.statuses.is_empty() {
                        o["s"] = json!(n.statuses);
                    }
                    if !n.params.is_empty() {
                        o["p"] = json!(n.params);
                    }
                    nodes.push(o);
                }
                Ok(json!({"nodes": nodes, "meta": {"truncated": map.truncated, "hidden": hidden_hosts.len(), "hidden_hosts": hidden_hosts.into_iter().take(5).collect::<Vec<_>>(), "scope": if rules.has_includes() { view.as_str() } else { "unset" }}}))
            })
        },
    );

    r.register(
        FnDesc::new("out.read", Effect::Reads)
            .doc("A spilled exec result (kage://out/<n>), optionally a byte range.")
            .arg("id", "string", "out id or kage://out/ handle")
            .returns("map")
            .opts(&[("range", "string", "A:B")]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let a = Args::new("out.read", &v);
                let raw = a.req_str("id")?;
                let h = Handle::id_of(&raw, Kind::Output).map_err(|e| CallError::usage(e.to_string()))?;
                if !h.id.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CallError::usage("bad out id"));
                }
                let path = cx.d.paths.dir.join("out").join(format!("{}.json", h.id));
                let text = std::fs::read(&path).map_err(|_| CallError::not_found(format!("no output {}", h)))?;
                let (off, len) = match a.str("range") {
                    Some(r) => parse_range(&r).ok_or_else(|| CallError::usage("range must be A:B"))?,
                    None => h.range.unwrap_or((0, 16 * 1024)),
                };
                let off = usize::try_from(off).unwrap_or(usize::MAX).min(text.len());
                let end = if len == 0 { text.len() } else { off.saturating_add(usize::try_from(len).unwrap_or(usize::MAX)).min(text.len()) };
                Ok(json!({"text": String::from_utf8_lossy(&text[off..end]), "offset": off, "total": text.len()}))
            })
        },
    );
}

/// Vault values this session sent, masked unless the session reveals them (`vault.reveal=always`).
fn masked(cx: &Cx, text: String) -> String {
    if cx.s.reveal_always() {
        text
    } else {
        cx.s.mask(&text)
    }
}

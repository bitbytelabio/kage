//! `icpt.*`: the intercept queue, configured per session ("owner"); the union of every
//! owner's sources is what the proxy holds. By default a session holds only its own agent
//! tag and only in-scope URLs. An owner narrows further by host, method, URL regex and a Rhai
//! filter, and may hold responses and WebSocket messages too.

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use kage_engine::Headers;
use kage_hook::{Filter, FilterInput};
use kage_proxy::{Hold, HoldCtx, InterceptConfig, InterceptEdit, InterceptItem, InterceptPhase};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind, fence, redact_head, wrap};
use regex::Regex;
use serde_json::{Value, json};

use crate::daemon::{Cx, Daemon};

/// How long one owner's Rhai filter may run on one item.
const FILTER_BUDGET: Duration = Duration::from_millis(50);

/// One session's intercept settings.
#[derive(Debug, Clone, Default)]
pub(crate) struct Owner {
    pub sources: BTreeSet<String>,
    pub requests: bool,
    pub responses: bool,
    pub websocket: bool,
    /// Seconds until a held item is forwarded unchanged; `0` waits forever.
    pub timeout_secs: u64,
    /// Hold out-of-scope URLs too.
    pub scope_all: bool,
    /// Host names (exact or `*.suffix`, lower case); empty: any.
    pub hosts: Vec<String>,
    /// Host names never held (same patterns); wins over `hosts`.
    pub skip_hosts: Vec<String>,
    /// Upper-case methods; empty: any.
    pub methods: Vec<String>,
    /// Matched against the whole URL.
    pub url_regex: Option<Regex>,
    /// A Rhai flow filter (see `kage_hook::Filter`).
    pub filter: Option<Filter>,
}

impl Owner {
    fn wants_phase(&self, p: InterceptPhase) -> bool {
        match p {
            InterceptPhase::Request => self.requests,
            InterceptPhase::Response => self.responses,
            InterceptPhase::Ws => self.websocket,
        }
    }

    fn host_ok(&self, host: &str) -> bool {
        (self.hosts.is_empty() || self.hosts.iter().any(|h| host_matches(h, host)))
            && !self.skip_hosts.iter().any(|h| host_matches(h, host))
    }

    /// Whether this owner holds the item (its source and scope already checked).
    fn matches(&self, ctx: &HoldCtx<'_>, url: &str) -> bool {
        let req = &ctx.flow.request;
        // A plain WebSocket inside CONNECT shows (and matches) as its GET handshake.
        let method =
            if ctx.phase == InterceptPhase::Ws && req.method.eq_ignore_ascii_case("CONNECT") {
                "GET"
            } else {
                req.method.as_str()
            };
        if !self.wants_phase(ctx.phase)
            || !self.host_ok(&kage_engine::uri_hostname(&req.url).to_ascii_lowercase())
            || (!self.methods.is_empty()
                && !self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
            || self.url_regex.as_ref().is_some_and(|re| !re.is_match(url))
        {
            return false;
        }
        let Some(f) = &self.filter else {
            return true;
        };
        let req_headers = pairs(&req.header);
        let (status, resp_headers, resp_body) = match (ctx.phase, ctx.flow.response.as_ref()) {
            (InterceptPhase::Response, Some(r)) => (
                i64::from(r.status_code),
                pairs(&r.header),
                r.body.as_deref().unwrap_or_default(),
            ),
            _ => (0, Vec::new(), &[][..]),
        };
        let input = FilterInput {
            phase: match ctx.phase {
                InterceptPhase::Request => "request",
                InterceptPhase::Response => "response",
                InterceptPhase::Ws => "ws",
            },
            tag: ctx.tag,
            origin: "proxy",
            method,
            url,
            req_headers: &req_headers,
            req_body: &req.body,
            status,
            resp_headers: &resp_headers,
            resp_body,
            ws: ctx
                .ws
                .map(|w| (w.from_client, w.binary, w.content.as_slice())),
        };
        f.matches(&input, Some(Instant::now() + FILTER_BUDGET))
            .unwrap_or(false)
    }
}

/// `host` is `pattern` or, for `*.suffix`, the suffix or one of its subdomains.
fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            host == suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.'))
        }
        None => host == pattern,
    }
}

fn pairs(h: &Headers) -> Vec<(String, String)> {
    h.iter()
        .flat_map(|(k, vs)| {
            vs.iter()
                .map(move |v| (k.to_owned(), String::from_utf8_lossy(v).into_owned()))
        })
        .collect()
}

fn apply(d: &Daemon) {
    let owners = d.icpt.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = InterceptConfig::default();
    for o in owners.values() {
        cfg.sources.extend(o.sources.iter().cloned());
        cfg.responses |= o.responses;
        cfg.websocket |= o.websocket;
    }
    drop(owners);
    d.traffic.intercept().set_config(cfg);
}

/// `timeout` seconds (default 120; 0 = until released); negative is a usage error.
fn timeout_of(a: &Args<'_>) -> Result<u64, CallError> {
    let timeout = a.i64_or("timeout", 120)?;
    if timeout < 0 {
        return Err(CallError::usage(format!(
            "timeout must be >= 0 seconds (0 = until released), got {timeout}"
        )));
    }
    Ok(timeout.unsigned_abs())
}

/// The hold timeout when several owners hold an item: the shortest finite one, else forever.
fn merge_timeout(acc: Option<u64>, t: u64) -> Option<u64> {
    Some(match (acc, t) {
        (None, t) => t,
        (Some(0), t) | (Some(t), 0) => t,
        (Some(a), b) => a.min(b),
    })
}

/// Installs the hold hook (`held` events) and the per-owner filter (scope, matchers, Rhai,
/// timeout).
pub(crate) fn install_hooks(d: &Arc<Daemon>) {
    let w: Weak<Daemon> = Arc::downgrade(d);
    d.traffic.intercept().set_on_hold(Some(Arc::new(move |item: &InterceptItem| {
        let Some(d) = w.upgrade() else { return };
        let size = item.body.len();
        let what = match item.phase {
            InterceptPhase::Request => format!("{} {}", item.method, item.url),
            InterceptPhase::Response => format!("{} {} → {}", item.method, item.url, item.status),
            InterceptPhase::Ws => format!("ws {} {}", item.direction, item.url),
        };
        let (id, tag, url, phase, direction) =
            (item.id, item.tag.clone(), item.url.clone(), item.phase, item.direction.clone());
        // The scope check and the event write may block: not on the proxy's async worker.
        tokio::task::spawn_blocking(move || {
            let inside = scope_in(&d, &url);
            d.events.emit(
                "held",
                "",
                &format!("{} tag={} {what} {}", Handle::new(Kind::Intercept, id.to_string()), if tag.is_empty() { "-" } else { &tag }, human_size(size)),
                json!({"id": id, "tag": tag, "url": url, "phase": phase, "direction": direction, "scope": if inside { "in" } else { "out" }}),
            );
        });
    })));
    let w: Weak<Daemon> = Arc::downgrade(d);
    d.traffic
        .intercept()
        .set_hold_filter(Some(Arc::new(move |ctx: &HoldCtx<'_>| {
            let d = w.upgrade()?;
            let candidates: Vec<(String, Owner)> = d
                .icpt
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|(_, o)| {
                    kage_proxy::source_selected(&o.sources, ctx.tag) && o.wants_phase(ctx.phase)
                })
                .map(|(id, o)| (id.clone(), o.clone()))
                .collect();
            if candidates.is_empty() {
                return None;
            }
            let url = kage_proxy::item_url(ctx.flow, ctx.phase);
            let inside = scope_in(&d, &url);
            let mut timeout = None;
            let mut owners = BTreeSet::new();
            for (id, o) in candidates
                .into_iter()
                .filter(|(_, o)| (o.scope_all || inside) && o.matches(ctx, &url))
            {
                timeout = merge_timeout(timeout, o.timeout_secs);
                owners.insert(id);
            }
            Some(Hold {
                timeout_secs: timeout?,
                owners,
            })
        })));
}

fn scope_in(d: &Daemon, url: &str) -> bool {
    let rules = d.scope.rules();
    !rules.has_includes() || rules.url_in(url)
}

fn human_size(n: usize) -> String {
    if n < 1024 {
        format!("{n}B")
    } else {
        format!("{:.1}KiB", n as f64 / 1024.0)
    }
}

fn item_row(i: &InterceptItem) -> Value {
    let mut v = json!({
        "id": i.id,
        "h": Handle::new(Kind::Intercept, i.id.to_string()).to_string(),
        "phase": i.phase,
        "tag": i.tag,
        "m": i.method,
        "url": i.url,
        "s": i.status,
        "len": i.body.len(),
        "t": i.created_at.as_second(),
        "deadline": i.deadline_at,
    });
    if i.phase == InterceptPhase::Ws {
        v["dir"] = json!(i.direction);
        v["binary"] = json!(i.binary);
    }
    v
}

fn find(cx: &Cx, a: &Args<'_>) -> Result<std::sync::Arc<InterceptItem>, CallError> {
    let raw = a.req_str("id")?;
    let id: u64 = Handle::id_of(&raw, Kind::Intercept)
        .map_err(|e| CallError::usage(e.to_string()))?
        .id
        .parse()
        .map_err(|_| CallError::usage("intercept id must be a number"))?;
    cx.d.traffic
        .intercept()
        .items()
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| {
            CallError::not_found(format!(
                "no held item {id} (forwarded, dropped or timed out)"
            ))
        })
}

/// An owner from `icpt.on` arguments.
fn owner_of(cx: &Cx, a: &Args<'_>) -> Result<Owner, CallError> {
    let mut sources: BTreeSet<String> = a.strings("sources").into_iter().collect();
    if sources.is_empty() && a.get("sources").is_none() {
        sources.insert(cx.s.tag.clone());
    }
    let phases = a.strings("phases");
    let (requests, responses, websocket) = if phases.is_empty() {
        (true, a.bool("responses")?, a.bool("websocket")?)
    } else {
        for p in &phases {
            if !matches!(p.as_str(), "request" | "response" | "ws") {
                return Err(CallError::usage(format!(
                    "phases: request, response or ws, got {p:?}"
                )));
            }
        }
        let has = |p: &str| phases.iter().any(|x| x == p);
        (has("request"), has("response"), has("ws"))
    };
    let scope = a.str_or("scope", "in");
    if scope != "in" && scope != "all" {
        return Err(CallError::usage(format!(
            "scope must be in or all, got {scope:?}"
        )));
    }
    let url_regex = a
        .str("url_regex")
        .map(|r| Regex::new(&r).map_err(|e| CallError::usage(format!("url_regex: {e}"))))
        .transpose()?;
    let filter = a
        .str("filter")
        .map(|src| Filter::compile(&src).map_err(|e| CallError::usage(format!("filter: {e}")).with_hint("a Rhai expression over `f`, e.g. f.method == \"POST\" && f.path.starts_with(\"/api/\")")))
        .transpose()?;
    Ok(Owner {
        sources,
        requests,
        responses,
        websocket,
        timeout_secs: timeout_of(a)?,
        scope_all: scope == "all",
        hosts: a
            .strings("host")
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect(),
        skip_hosts: a
            .strings("skip_host")
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect(),
        methods: a
            .strings("methods")
            .into_iter()
            .map(|m| m.to_ascii_uppercase())
            .collect(),
        url_regex,
        filter,
    })
}

fn owner_json(o: &Owner) -> Value {
    let mut phases = Vec::new();
    if o.requests {
        phases.push("request");
    }
    if o.responses {
        phases.push("response");
    }
    if o.websocket {
        phases.push("ws");
    }
    json!({
        "sources": o.sources,
        "phases": phases,
        "timeout": o.timeout_secs,
        "scope": if o.scope_all { "all" } else { "in" },
        "host": o.hosts,
        "skip_host": o.skip_hosts,
        "methods": o.methods,
        "url_regex": o.url_regex.as_ref().map(Regex::as_str),
        "filter": o.filter.as_ref().map(Filter::source),
    })
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("icpt.on", Effect::Mutates)
            .idempotent()
            .doc("Starts holding this session's traffic (its agent tag) for review: only in-scope URLs unless scope=all. `sources` adds other tags (\"\" = untagged human traffic, a trailing * matches a prefix: profile-* = every browser profile). Narrow with host, methods, url_regex and a Rhai `filter` over `f` (f.method, f.host, f.path, f.query, f.url, f.req_headers, f.req_body, f.status, f.resp_headers, f.resp_body, f.phase, f.ws_text, f.ws_from_client…; e.g. `f.method == \"POST\" && f.path.starts_with(\"/api/\")`); skip_host never holds those hosts. Holds requests by default; responses=true and websocket=true (or phases) add responses and WebSocket messages. Held items emit `held` events and are forwarded unchanged after `timeout` seconds (0 = until released).")
            .example("icpt.on(#{methods: [\"POST\"], filter: \"f.path.starts_with(\\\"/api/\\\")\", websocket: true})")
            .returns("map")
            .opts(&[
                ("sources", "array", "tags to hold (default: this session's tag); \"\" = untagged, trailing * = prefix"),
                ("responses", "bool", "hold responses too"),
                ("websocket", "bool", "hold WebSocket messages too"),
                ("phases", "array", "instead of the flags: any of request, response, ws"),
                ("host", "array", "only these hosts (exact or *.suffix)"),
                ("skip_host", "array", "never these hosts (exact or *.suffix); wins over host"),
                ("methods", "array", "only these methods"),
                ("url_regex", "string", "only URLs matching this regex"),
                ("filter", "string", "only flows this Rhai expression (or fn filter(f)) returns true for"),
                ("timeout", "int", "seconds until forwarded unchanged (default 120; 0 = forever)"),
                ("scope", "string", "in (default) or all"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.on", &v);
            let owner = owner_of(&cx, &a)?;
            let out = owner_json(&owner);
            cx.d.icpt.lock().unwrap_or_else(|e| e.into_inner()).insert(cx.s.id.clone(), owner);
            apply(&cx.d);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("icpt.off", Effect::Mutates)
            .idempotent()
            .doc("Stops this session's holding; its held items are forwarded unchanged.")
            .returns("map"),
        |cx: Cx, _v| async move {
            cx.d.icpt
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&cx.s.id);
            apply(&cx.d);
            // Items other sessions still hold stay held.
            cx.d.traffic.intercept().disown(&cx.s.id);
            Ok(json!({"on": false, "held": cx.d.traffic.intercept().held_len()}))
        },
    );
    r.register(
        FnDesc::new("icpt.ls", Effect::Reads)
            .doc("Held items (requests, responses and WebSocket messages), oldest first, plus this session's intercept settings.")
            .returns("map"),
        |cx: Cx, _v| async move {
            let items: Vec<Value> =
                cx.d.traffic
                    .intercept()
                    .items()
                    .iter()
                    .map(|i| item_row(i))
                    .collect();
            let mine = cx.d.icpt.lock().unwrap_or_else(|e| e.into_inner()).get(&cx.s.id).map(owner_json);
            Ok(json!({"items": items, "meta": {"total": items.len(), "settings": mine}}))
        },
    );
    r.register(
        FnDesc::new("icpt.show", Effect::Reads)
            .doc("A held item as raw HTTP (or a WebSocket message) in an untrusted fence (credentials redacted unless reveal).")
            .arg("id", "string", "item id or kage://ic/ handle")
            .returns("map")
            .opts(&[("reveal", "bool", "show credential headers")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.show", &v);
            let i = find(&cx, &a)?;
            let mut head = match i.phase {
                InterceptPhase::Request => format!("{} {} HTTP/1.1\n", i.method, i.url),
                InterceptPhase::Response => format!("HTTP {}\n", i.status),
                InterceptPhase::Ws => format!("WebSocket {} {} message on {}\n", i.direction, if i.binary { "binary" } else { "text" }, i.url),
            };
            for (k, v) in &i.headers {
                head.push_str(&format!("{k}: {v}\n"));
            }
            if !a.bool("reveal")? {
                head = redact_head(&head);
            } else if !cx.exec {
                let (cx3, obj) = (cx.clone(), Handle::new(Kind::Intercept, i.id.to_string()).to_string());
                tokio::task::spawn_blocking(move || super::vault::audit_reveal(&cx3, &obj))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?;
            }
            let body: String = if i.body_base64 { format!("[base64 body, {} chars]", i.body.len()) } else { i.body.chars().take(8192).collect() };
            let kind = match i.phase {
                InterceptPhase::Request => "request",
                InterceptPhase::Response => "response",
                InterceptPhase::Ws => "message",
            };
            let text = format!("# {} {kind} tag={}\n{}", Handle::new(Kind::Intercept, i.id.to_string()), i.tag, fence(kind, &i.id.to_string(), &format!("{head}\n{body}")));
            Ok(json!({"text": wrap(&text, kage_view::WRAP_WIDTH)}))
        },
    );
    r.register(
        FnDesc::new("icpt.get", Effect::Reads)
            .doc("A held item as structured fields for editing: method, url, status, headers [[name, value]], the whole body (body_base64: base64 text); dir and binary for a WebSocket message. Credentials redacted unless reveal (audited).")
            .arg("id", "string", "item id or kage://ic/ handle")
            .returns("map")
            .opts(&[("reveal", "bool", "credential headers unredacted (audited)")])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.get", &v);
            let i = find(&cx, &a)?;
            let h = Handle::new(Kind::Intercept, i.id.to_string()).to_string();
            // The head `icpt.show` renders, redacted the same way, split back into fields.
            let mut head = String::from("-\n");
            for (k, v) in &i.headers {
                head.push_str(&format!("{k}: {v}\n"));
            }
            if !a.bool("reveal")? {
                head = redact_head(&head);
            } else if !cx.exec {
                let (cx3, obj) = (cx.clone(), h.clone());
                tokio::task::spawn_blocking(move || super::vault::audit_reveal(&cx3, &obj))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?;
            }
            let headers: Vec<Value> = head
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once(": "))
                .map(|(k, v)| json!([k, v]))
                .collect();
            let mut out = json!({
                "id": i.id,
                "h": h,
                "phase": i.phase,
                "tag": i.tag,
                "method": i.method,
                "url": i.url,
                "status": i.status,
                "headers": headers,
                "body": i.body,
                "body_base64": i.body_base64,
            });
            if i.phase == InterceptPhase::Ws {
                out["dir"] = json!(i.direction);
                out["binary"] = json!(i.binary);
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("icpt.fwd", Effect::Sends)
            .takes_secrets()
            .doc("Forwards a held item, optionally edited: method, url (requests), status (responses), headers (replaces all, [[name, value]]), body. A WebSocket message takes body (body_base64 for binary) only. Placeholders expand.")
            .arg("id", "string", "item id or handle")
            .returns("map")
            .opts(&[("method", "string", ""), ("url", "string", ""), ("status", "int", ""), ("headers", "array", "[[name, value]] (replaces all)"), ("body", "string", ""), ("body_base64", "bool", "body is base64"), ("intercept_response", "bool", "a held request: also hold its response for this session, even when responses are not held")]),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.fwd", &v);
            let i = find(&cx, &a)?;
            let hold_response = if a.bool("intercept_response")? {
                if i.phase != InterceptPhase::Request {
                    return Err(CallError::usage("intercept_response applies to held requests only"));
                }
                let timeout_secs = cx
                    .d
                    .icpt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&cx.s.id)
                    .map(|o| o.timeout_secs)
                    .ok_or_else(|| CallError::usage("intercept is off for this session; icpt.on first"))?;
                Some(Hold {
                    timeout_secs,
                    owners: BTreeSet::from([cx.s.id.clone()]),
                })
            } else {
                None
            };
            if i.phase == InterceptPhase::Ws && ["method", "url", "status", "headers"].iter().any(|k| a.get(k).is_some()) {
                return Err(CallError::usage("a WebSocket message takes a body edit only"));
            }
            let edited = ["method", "url", "status", "headers", "body"].iter().any(|k| a.get(k).is_some());
            let edit = if edited {
                let method = a.str("method");
                let status = a.i64("status")?.map(|s| u16::try_from(s).unwrap_or(0));
                let body_base64 = a.bool("body_base64")?;
                let raw_headers: Option<Vec<(String, String)>> = match a.get("headers") {
                    Some(Value::Array(hs)) => Some(
                        hs.iter()
                            .filter_map(|h| {
                                h.as_array().filter(|kv| kv.len() == 2).map(|kv| {
                                    (
                                        kv[0].as_str().unwrap_or_default().to_owned(),
                                        kv[1].as_str().unwrap_or_default().to_owned(),
                                    )
                                })
                            })
                            .collect(),
                    ),
                    _ => None,
                };
                let raw_body = a.str("body");
                if body_base64 && let Some(b) = &raw_body {
                    base64::engine::general_purpose::STANDARD
                        .decode(b.trim())
                        .map_err(|_| CallError::usage("body is not valid base64"))?;
                }
                let raw_url = a.str("url");
                // Offload sync vault/SQLite placeholder expansion off Tokio workers.
                let cx2 = cx.clone();
                type ExpandedEdit = (
                    Option<Vec<(String, String)>>,
                    Option<String>,
                    Option<String>,
                );
                let (headers, body, url) = tokio::task::spawn_blocking(
                    move || -> Result<ExpandedEdit, CallError> {
                        let probes = super::expand::Probes::default();
                        let ex = |t: &str| -> Result<String, CallError> {
                            let e = super::expand::expand_text(&cx2, t, &probes)?;
                            cx2.s.remember_secrets(&e.secrets);
                            Ok(e.text)
                        };
                        let headers = raw_headers
                            .map(|hs| {
                                hs.into_iter()
                                    .map(|(k, v)| ex(&v).map(|v| (k, v)))
                                    .collect::<Result<Vec<_>, _>>()
                            })
                            .transpose()?;
                        let body = match raw_body {
                            Some(b) if body_base64 => Some(b),
                            Some(b) => Some(ex(&b)?),
                            None => None,
                        };
                        let url = raw_url.map(|u| ex(&u)).transpose()?;
                        Ok((headers, body, url))
                    },
                )
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??;
                if let Some(u) = &url {
                    crate::egress::check(&cx, u).await?;
                }
                // A request goes where its Host says too: an edited Host is checked like a URL.
                if i.phase == InterceptPhase::Request
                    && let Some(hs) = &headers
                    && crate::egress::enforced(&cx.d, &cx.s)
                {
                    let target = url.as_deref().unwrap_or(&i.url);
                    let parsed = url::Url::parse(target)
                        .map_err(|e| CallError::usage(format!("url: {e}")))?;
                    let pq = match parsed.query() {
                        Some(q) => format!("{}?{q}", parsed.path()),
                        None => parsed.path().to_owned(),
                    };
                    for (k, v) in hs.iter().filter(|(k, _)| k.eq_ignore_ascii_case("host")) {
                        let v = v.trim();
                        if !crate::egress::authority_syntax_ok(v) {
                            return Err(CallError::usage(format!("{k}: {v:?} is not host[:port]")));
                        }
                        crate::egress::check(&cx, &format!("{}://{v}{pq}", parsed.scheme())).await?;
                    }
                }
                Some(InterceptEdit {
                    method,
                    url,
                    status,
                    headers,
                    body,
                    body_base64,
                })
            } else {
                None
            };
            // Spent once the edit is known to be valid and allowed (off the async workers).
            let cx3 = cx.clone();
            tokio::task::spawn_blocking(move || super::http::spend(&cx3, 1))
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??;
            let ic = cx.d.traffic.intercept();
            let intercept_response = hold_response.is_some();
            match hold_response {
                Some(hold) => ic.forward_and_hold_response(i.id, edit, hold),
                None => ic.forward(i.id, edit),
            }
            .map_err(|e| CallError::usage(e.to_string()))?;
            Ok(json!({"forwarded": i.id, "edited": edited, "intercept_response": intercept_response}))
        },
    );
    r.register(
        FnDesc::new("icpt.fwd_all", Effect::Sends)
            .idempotent()
            .doc("Forwards every held item unchanged (every session's), oldest first.")
            .returns("map"),
        |cx: Cx, _v| async move {
            let n = cx.d.traffic.intercept().held_len();
            if n > 0 {
                super::http::spend_async(&cx, i64::try_from(n).unwrap_or(i64::MAX)).await?;
            }
            Ok(json!({"forwarded": cx.d.traffic.intercept().forward_all()}))
        },
    );
    r.register(
        FnDesc::new("icpt.drop", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Drops a held item: a request's client gets an empty 502; a WebSocket message is not delivered.")
            .arg("id", "string", "item id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.drop", &v);
            let i = find(&cx, &a)?;
            cx.d.traffic
                .intercept()
                .drop_item(i.id)
                .map_err(|e| CallError::usage(e.to_string()))?;
            Ok(json!({"dropped": i.id}))
        },
    );
    r.register(
        FnDesc::new("icpt.drop_all", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Drops every held item: requests get an empty 502, WebSocket messages are not delivered.")
            .returns("map"),
        |cx: Cx, _v| async move { Ok(json!({"dropped": cx.d.traffic.intercept().drop_all()})) },
    );
    r.register(
        FnDesc::new("icpt.sources", Effect::Reads)
            .doc("Traffic sources (tags) seen in the last 10 minutes or configured, with held counts.")
            .returns("map"),
        |cx: Cx, _v| async move { Ok(json!({"items": cx.d.traffic.intercept().sources()})) },
    );
}

/// Drops `session`'s intercept settings (session closed or expired).
pub(crate) fn forget(d: &Daemon, session: &str) {
    let removed = d
        .icpt
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(session)
        .is_some();
    if removed {
        apply(d);
    }
    d.traffic.intercept().disown(session);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_timeout_is_usage_error() {
        let err = timeout_of(&Args::new("icpt.on", &json!({"timeout": -1}))).unwrap_err();
        assert!(err.message.contains("got -1"), "{}", err.message);
        assert_eq!(
            timeout_of(&Args::new("icpt.on", &json!({}))).ok(),
            Some(120)
        );
        assert_eq!(
            timeout_of(&Args::new("icpt.on", &json!({"timeout": 0}))).ok(),
            Some(0)
        );
    }

    #[test]
    fn timeouts_merge_to_shortest_finite_else_forever() {
        assert_eq!(
            [0u64, 0].iter().fold(None, |a, t| merge_timeout(a, *t)),
            Some(0)
        );
        assert_eq!(
            [0u64, 30, 120]
                .iter()
                .fold(None, |a, t| merge_timeout(a, *t)),
            Some(30)
        );
        assert_eq!(
            [120u64, 0].iter().fold(None, |a, t| merge_timeout(a, *t)),
            Some(120)
        );
        assert_eq!(std::iter::empty::<u64>().fold(None, merge_timeout), None);
    }

    #[test]
    fn host_patterns() {
        let o = Owner {
            hosts: vec!["*.example.com".into(), "api.test".into()],
            ..Owner::default()
        };
        assert!(o.host_ok("a.example.com"));
        assert!(o.host_ok("example.com"));
        assert!(o.host_ok("api.test"));
        assert!(!o.host_ok("badexample.com"));
        assert!(Owner::default().host_ok("anything"));
        let skip = Owner {
            skip_hosts: vec!["*.google.com".into()],
            ..Owner::default()
        };
        assert!(!skip.host_ok("www.google.com"));
        assert!(!skip.host_ok("google.com"));
        assert!(skip.host_ok("example.org"));
        assert!(skip.host_ok("notgoogle.com"));
        let both = Owner {
            hosts: vec!["*.google.com".into()],
            ..skip
        };
        assert!(!both.host_ok("a.google.com"), "skip_host wins over host");
    }
}

//! `http.*` and `diff`: the Repeater with response fingerprints, diffs, placeholders, scope
//! warnings and request budgets.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_proxy::{
    BodySide, ReplayHeader, ReplayHttp, ReplayMode, ReplayRequest, ReplayResult, WsReplayMessage,
    WsReplayRequest,
};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Map, Value, json};

use super::blocking;
use super::expand::{Probes, oast_probes};
use super::history::ex_id;
use crate::daemon::{Cx, Daemon};
use crate::sessions::Session;
use crate::util::proxy_err;

/// Response body bytes compared by `diff` and fingerprinted.
const DIFF_BODY: u64 = 1 << 20;

/// A request being built.
#[derive(Debug, Clone, Default)]
pub(crate) struct Draft {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub parent: String,
    pub raw: Option<String>,
    /// Built from recorded (target-written) text: no placeholder in it is filled in (a vault
    /// value would go back to the target, an OAST or mail placeholder would hand it the
    /// operator's addresses), except the ones the caller wrote in its edits: `placeholders`.
    pub recorded: bool,
    /// With `recorded`: placeholders (as written) the caller's edits added, filled in at send.
    pub placeholders: Vec<String>,
}

impl Draft {
    fn from_json(v: &Value) -> Result<Self, CallError> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let headers = match v.get("headers") {
            Some(Value::Array(a)) => a.iter().filter_map(header_pair).collect(),
            Some(Value::Object(o)) => o
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.as_str().map_or_else(|| v.to_string(), str::to_owned),
                    )
                })
                .collect(),
            _ => Vec::new(),
        };
        let body = match (
            v.get("body"),
            v.get("body_base64")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        ) {
            (Some(Value::String(b)), true) => STANDARD
                .decode(b.trim())
                .map_err(|_| CallError::usage("req.body_base64: body is not valid base64"))?,
            _ => s("body").into_bytes(),
        };
        let method = s("method").to_uppercase();
        Ok(Self {
            method: if method.is_empty() {
                "GET".to_owned()
            } else {
                method
            },
            url: s("url"),
            headers,
            body,
            parent: s("parent"),
            raw: v.get("raw").and_then(Value::as_str).map(str::to_owned),
            recorded: v.get("recorded").and_then(Value::as_bool).unwrap_or(false),
            placeholders: v
                .get("placeholders")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    fn set_header(&mut self, name: &str, value: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.headers.push((name.to_owned(), value.to_owned()));
    }
}

/// Framing and hop headers a structured replay never copies from a recording: the sender
/// frames the body it sends.
pub(super) fn replayed_header(name: &str) -> bool {
    ![
        "host",
        "proxy-connection",
        "content-length",
        "transfer-encoding",
    ]
    .iter()
    .any(|h| name.trim().eq_ignore_ascii_case(h))
}

/// The headers of a recorded request head a structured replay copies (see [`replayed_header`]).
pub(super) fn recorded_headers(req_head: &str) -> Vec<(String, String)> {
    req_head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .filter(|(k, _)| replayed_header(k))
        .collect()
}

/// Writes `body` into a request JSON: text as `body`, other bytes as base64 with
/// `body_base64: true`.
pub(crate) fn body_fields(body: &[u8], out: &mut Value) {
    match std::str::from_utf8(body) {
        Ok(t) => out["body"] = Value::from(t),
        Err(_) => {
            out["body"] = Value::from(STANDARD.encode(body));
            out["body_base64"] = Value::Bool(true);
        }
    }
}

/// One header of a JSON header list: `[name, value]` (a non-string value as its JSON text) or a
/// `"Name: value"` line; `None` otherwise.
pub(super) fn header_pair(h: &Value) -> Option<(String, String)> {
    match h {
        Value::Array(kv) if kv.len() == 2 => Some((
            kv[0].as_str()?.to_owned(),
            kv[1]
                .as_str()
                .map_or_else(|| kv[1].to_string(), str::to_owned),
        )),
        Value::String(line) => line
            .split_once(':')
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())),
        _ => None,
    }
}

/// Header lines `"Name: value"` from an array or one string.
pub(super) fn header_list(a: &Args<'_>, k: &str) -> Vec<(String, String)> {
    match a.get(k) {
        Some(Value::Object(o)) => o
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str().map_or_else(|| v.to_string(), str::to_owned),
                )
            })
            .collect(),
        _ => a
            .strings(k)
            .iter()
            .filter_map(|l| {
                l.split_once(':')
                    .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            })
            .collect(),
    }
}

/// The keys of a request map (`Request::to_json` of kage-script).
const REQUEST_KEYS: &[&str] = &[
    "method",
    "url",
    "headers",
    "body",
    "body_base64",
    "parent",
    "raw",
    "recorded",
    "placeholders",
];

/// `http.send(#{from: id, path: "/x"})`: a first-argument map that is not a request (no
/// `url`/`raw`) carries options; a request map's keys that no request has (`persona`,
/// `timeout`, …) are options too, while its request keys stay the request.
fn flatten_req_opts(mut v: Value) -> Value {
    let Some(m) = v.as_object_mut() else {
        return v;
    };
    let Some(Value::Object(r)) = m.get_mut("req") else {
        return v;
    };
    let request = r.contains_key("url") || r.contains_key("raw");
    let keys: Vec<String> = r
        .keys()
        .filter(|k| !request || !REQUEST_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    let moved: Vec<(String, Value)> = keys
        .into_iter()
        .filter_map(|k| r.remove(&k).map(|val| (k, val)))
        .collect();
    if !request {
        m.remove("req");
    }
    for (k, val) in moved {
        m.entry(k).or_insert(val);
    }
    v
}

/// Builds the draft from `req`, `from` (+ patches) or `url`.
pub(crate) fn build_draft(cx: &Cx, a: &Args<'_>) -> Result<Draft, CallError> {
    let mut d = if let Some(r) = a.get("req") {
        Draft::from_json(r)?
    } else if a.get("from").is_some() {
        let h = ex_id(a, "from")?;
        let parts = cx.d.traffic.exchange_parts(&h.id).map_err(proxy_err)?;
        let body =
            cx.d.traffic
                .read_body(&h.id, BodySide::Req, false, 0, 0)
                .map_err(proxy_err)?;
        Draft {
            method: parts.meta.method,
            url: parts.meta.url,
            headers: recorded_headers(&parts.req_head),
            body: body.data,
            parent: h.id,
            raw: None,
            recorded: true,
            placeholders: Vec::new(),
        }
    } else {
        Draft {
            method: a.str_or("method", "GET").to_uppercase(),
            url: a
                .req_str("url")
                .map_err(|e| e.with_hint("pass req, from or url"))?,
            ..Draft::default()
        }
    };
    // On a recorded request only the caller's edits may name placeholders: vault values are
    // expanded here, the others (OAST, mail) noted to be filled in at send.
    let recorded = d.recorded;
    let mut noted: Vec<String> = Vec::new();
    let mut mine = |t: String| -> Result<String, CallError> {
        if !recorded {
            return Ok(t);
        }
        let e = super::expand::expand_kinds(
            cx,
            &t,
            &super::expand::Probes::default(),
            super::expand::Kinds::VaultOnly,
        )?;
        cx.s.remember_secrets(&e.secrets);
        for p in kage_vault::template::placeholders(&e.text) {
            if !noted.iter().any(|x| x == p) {
                noted.push(p.to_owned());
            }
        }
        Ok(e.text)
    };
    if let Some(m) = a.str("method") {
        d.method = m.to_uppercase();
    }
    if let Some(u) = a.str("url") {
        d.url = mine(u)?;
    }
    if let Some(p) = a.str("path").map(&mut mine).transpose()? {
        let mut u = url::Url::parse(&d.url).map_err(|e| CallError::usage(format!("url: {e}")))?;
        match p.split_once('?') {
            Some((path, q)) => {
                u.set_path(path);
                u.set_query(Some(q));
            }
            None => u.set_path(&p),
        }
        d.url = u.to_string();
    }
    // A new body is framed by the sender: a recorded length or chunked coding would lie.
    if a.get("body").is_some() {
        d.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    for (k, v) in header_list(a, "set_header") {
        d.set_header(&k, &mine(v)?);
    }
    for k in a.strings("del_header") {
        d.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(&k));
    }
    if let Some(b) = a.get("body") {
        d.body = mine(b.as_str().map_or_else(|| b.to_string(), str::to_owned))?.into_bytes();
    }
    if let Some(r) = a.str("raw") {
        let e = mine(r.clone())?;
        // A vault value changed the body: re-measure the Content-Length the caller's text stated.
        d.raw = Some(if recorded && e != r {
            wire_raw(&r, &e)
        } else {
            e
        });
    }
    for p in noted {
        if !d.placeholders.contains(&p) {
            d.placeholders.push(p);
        }
    }
    if d.url.is_empty() {
        return Err(CallError::usage("the request has no URL"));
    }
    Ok(d)
}

fn title_of(body: &str) -> String {
    let lower = body.to_ascii_lowercase();
    let Some(a) = lower.find("<title") else {
        return String::new();
    };
    let Some(open_end) = lower[a..].find('>') else {
        return String::new();
    };
    let start = a + open_end + 1;
    let Some(len) = lower[start..].find("</title") else {
        return String::new();
    };
    body[start..start + len]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect()
}

const NOTABLE: &[&str] = &[
    "server",
    "x-powered-by",
    "www-authenticate",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "content-security-policy",
    "x-frame-options",
];

/// The response fingerprint: title, redirect, cookie names, word count, notable headers.
pub(crate) fn fingerprint(headers: &[(String, String)], body: &[u8]) -> Value {
    let text = String::from_utf8_lossy(body);
    let mut cookies: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split('=').next().map(|n| n.trim().to_owned()))
        .collect();
    cookies.dedup();
    let notable: Map<String, Value> = headers
        .iter()
        .filter(|(k, _)| NOTABLE.contains(&k.to_ascii_lowercase().as_str()))
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                json!(v.chars().take(120).collect::<String>()),
            )
        })
        .collect();
    let mut fp = json!({"words": text.split_whitespace().count()});
    let title = title_of(&text);
    if !title.is_empty() {
        fp["title"] = json!(title);
    }
    if let Some((_, loc)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
    {
        fp["redirect"] = json!(loc);
    }
    if !cookies.is_empty() {
        fp["set_cookies"] = json!(cookies);
    }
    if !notable.is_empty() {
        fp["headers"] = Value::Object(notable);
    }
    fp
}

/// Decoded body, status and content type of a recorded response.
fn response_of(cx: &Cx, id: &str) -> Result<(u16, String, Vec<u8>), CallError> {
    let meta = cx.d.traffic.meta(id).map_err(proxy_err)?;
    let b =
        cx.d.traffic
            .read_body(id, BodySide::Resp, true, 0, DIFF_BODY)
            .map_err(proxy_err)?;
    Ok((
        u16::try_from(meta.status).unwrap_or(0),
        meta.content_type,
        b.data,
    ))
}

/// `kage_diff::compare` of two recorded responses.
pub(crate) fn diff_ids(cx: &Cx, a: &str, b: &str) -> Result<Value, CallError> {
    let (sa, ca, ba) = response_of(cx, a)?;
    let (sb, cb, bb) = response_of(cx, b)?;
    let r = kage_diff::compare(
        &kage_diff::Resp {
            status: sa,
            content_type: &ca,
            body: &ba,
        },
        &kage_diff::Resp {
            status: sb,
            content_type: &cb,
            body: &bb,
        },
    );
    let mut v = serde_json::to_value(&r).unwrap_or_default();
    v["similarity"] = json!((r.similarity * 1000.0).round() / 1000.0);
    Ok(v)
}

/// A session's `budget.requests` cap. A cap above i64::MAX is as good as none, but still a
/// cap: saturated, never dropped.
pub(crate) fn budget_cap(s: &Session) -> Result<Option<i64>, CallError> {
    s.setting("budget.requests")
        .map(|v| {
            v.trim()
                .parse::<u64>()
                .map(|n| i64::try_from(n).unwrap_or(i64::MAX))
                .map_err(|_| CallError::usage(format!("budget.requests is not a number: {v}")))
        })
        .transpose()
}

/// The budget links `(id, parent, cap)` of `s` and its live ancestors, `s` first; a parent
/// that closed or expired is followed through the recorded chain instead.
pub(crate) fn budget_links(
    d: &Daemon,
    s: &Session,
) -> Result<Vec<(String, String, Option<i64>)>, CallError> {
    let mut live: Vec<(String, String, Option<i64>)> =
        vec![(s.id.clone(), s.parent.clone(), budget_cap(s)?)];
    let mut parent = s.parent.clone();
    while !parent.is_empty()
        && live.len() <= crate::state::MAX_CHAIN
        && !live.iter().any(|(id, ..)| *id == parent)
    {
        let Some(p) = d.sessions.resolve(&parent) else {
            break;
        };
        live.push((p.id.clone(), p.parent.clone(), budget_cap(&p)?));
        parent = p.parent.clone();
    }
    Ok(live)
}

/// Records `s`'s budget links now (at open/startup), never clearing an already-recorded cap.
pub(crate) fn budget_record(d: &Daemon, s: &Session) -> Result<(), CallError> {
    d.state.budget_link(&budget_links(d, s)?)
}

/// Applies an explicit `session.set budget.requests=...` edit for live session `s`.
pub(crate) fn budget_set_cap(d: &Daemon, s: &Session) -> Result<(), CallError> {
    d.state.budget_set_cap(&budget_links(d, s)?)
}

/// Checks and counts the request budget (`budget.requests`) of the session and of every
/// ancestor session: a subagent's requests count against its parents' caps too. Counters live
/// in the project state, so a daemon restart does not reset them.
/// [`spend`] off the async workers: the budget is a SQLite write.
pub(crate) async fn spend_async(cx: &Cx, n: i64) -> Result<(), CallError> {
    let cx = cx.clone();
    tokio::task::spawn_blocking(move || spend(&cx, n))
        .await
        .map_err(|e| CallError::runtime(e.to_string()))?
}

pub(crate) fn spend(cx: &Cx, n: i64) -> Result<(), CallError> {
    let live = budget_links(&cx.d, &cx.s)?;
    cx.d.state.budget_spend(&live, n).map_err(|e| match e {
        crate::state::BudgetErr::Db(e) => {
            CallError::runtime(format!("request budget check failed: {e}"))
        }
        crate::state::BudgetErr::Exhausted { session, sent, cap } => {
            let whose = if session == cx.s.id {
                String::new()
            } else {
                format!(" of parent session {session}")
            };
            CallError::budget(format!("request budget{whose} exhausted ({sent}/{cap})"))
                .with_hint("raise it: kage session set budget.requests=N (empty = no cap)")
        }
    })
}

/// Warns (and emits `scope-out`) when `url` is outside an active scope; never blocks.
pub(crate) fn scope_note(cx: &Cx, url: &str, id: &str) -> Option<&'static str> {
    let rules = cx.d.scope.rules();
    if !rules.has_includes() || rules.url_in(url) {
        return rules.has_includes().then_some("in");
    }
    cx.d.events.emit(
        "scope-out",
        &cx.s.id,
        &format!(
            "{} sent out of scope by {} (recorded {})",
            url,
            cx.s.handle(),
            kage_view::Handle::exchange(id)
        ),
        json!({"url": url, "exchange": id, "scope": "out"}),
    );
    Some("out")
}

/// How [`send_draft`] sends.
pub(crate) struct SendOpts {
    pub(crate) persona: Option<String>,
    pub(crate) mode: ReplayMode,
    pub(crate) http: Option<ReplayHttp>,
    /// Applies the project's hook rules.
    pub(crate) hooks: bool,
    /// Recorded origin (empty = repeater).
    pub(crate) origin: String,
    pub(crate) timeout: Duration,
    /// Sends per second per host (None: the job's rate, else config `pacer.rps`).
    pub(crate) rps: Option<f64>,
    /// Reapplied to the raw request after the persona's lines (a scan probe's shape wins).
    pub(crate) after_persona: Option<kage_proxy::RawEdit>,
    /// `draft.raw` is final: sent without placeholder expansion or newline rewriting.
    pub(crate) raw_verbatim: bool,
    /// A persona's login macro may run when the answer says it logged out. Off for a send
    /// that tampers with the credentials itself (its 401 is the finding, not an expiry).
    pub(crate) refresh: bool,
}

/// Sends a draft as the session (placeholders expanded, budget spent) and returns the
/// replay result and the expansion's probes.
pub(crate) async fn send_draft(
    cx: &Cx,
    d: Draft,
    o: SendOpts,
) -> Result<(ReplayResult, Probes, String), CallError> {
    let SendOpts {
        persona,
        mode,
        http,
        hooks,
        origin,
        timeout,
        rps,
        after_persona,
        raw_verbatim,
        refresh,
    } = o;
    let rps = rps.or(cx.rps);
    // When `raw_verbatim` is set (e.g. `scan.probe`), `d.raw` is already expanded and sent
    // verbatim; recorded `d.url`/`d.body`/`d.headers` are not sent, so do not create orphan
    // OAST probes or expand target-written placeholders in them.
    let probes = if raw_verbatim {
        Probes::default()
    } else if d.recorded {
        // Only the caller's own placeholders: never one the target wrote.
        let texts: Vec<&str> = d.placeholders.iter().map(String::as_str).collect();
        oast_probes(cx, &texts).await?
    } else {
        let mut texts: Vec<&str> = vec![&d.url];
        texts.extend(std::str::from_utf8(&d.body).ok());
        texts.extend(d.headers.iter().map(|(_, v)| v.as_str()));
        if let Some(r) = &d.raw {
            texts.push(r);
        }
        oast_probes(cx, &texts).await?
    };
    let cx2 = cx.clone();
    let probes2 = probes.clone();
    let (req, secrets) = tokio::task::spawn_blocking(move || -> Result<_, CallError> {
        let mut secrets = Vec::new();
        let kinds = if d.recorded {
            super::expand::Kinds::Only(&d.placeholders)
        } else {
            super::expand::Kinds::All
        };
        let mut ex = |t: &str| -> Result<String, CallError> {
            let e = super::expand::expand_kinds(&cx2, t, &probes2, kinds)?;
            secrets.extend(e.secrets);
            Ok(e.text)
        };
        let (url, body, headers) = if raw_verbatim {
            let headers = d
                .headers
                .into_iter()
                .map(|(name, value)| ReplayHeader { name, value })
                .collect();
            (d.url, d.body, headers)
        } else {
            let url = ex(&d.url)?;
            // A body that is not text is sent byte-exact, never expanded.
            let body = match std::str::from_utf8(&d.body) {
                Ok(t) => ex(t)?.into_bytes(),
                Err(_) => d.body.clone(),
            };
            let mut headers = Vec::with_capacity(d.headers.len());
            for (k, v) in &d.headers {
                headers.push(ReplayHeader {
                    name: k.clone(),
                    value: ex(v)?,
                });
            }
            (url, body, headers)
        };
        let raw = match &d.raw {
            Some(r) if raw_verbatim => Some(r.clone().into_bytes()),
            Some(r) => Some(wire_raw(r, &ex(r)?).into_bytes()),
            None => None,
        };
        let url = if raw.is_some() {
            raw_dial_url(&url)
        } else {
            url
        };
        let mode = if raw.is_some() && mode == ReplayMode::Proxy {
            ReplayMode::Raw
        } else {
            mode
        };
        Ok((
            ReplayRequest {
                method: d.method.clone(),
                url,
                headers,
                body,
                apply_rules: hooks,
                mode,
                http_version: http,
                raw,
                macro_gate: (persona.is_some() && refresh)
                    .then(|| super::persona::macro_gate(&cx2)),
                macro_expand: persona
                    .is_some()
                    .then(|| super::persona::macro_expand(&cx2)),
                macro_browser: persona
                    .is_some()
                    .then(|| super::browser_login::macro_browser(&cx2)),
                persona,
                parent_id: d.parent.clone(),
                tag: cx2.s.tag.clone(),
                origin,
                after_persona,
                ..ReplayRequest::default()
            },
            secrets,
        ))
    })
    .await
    .map_err(|e| CallError::runtime(e.to_string()))??;
    cx.s.remember_secrets(&secrets);
    let mut req = req;
    let url = req.url.clone();
    crate::egress::check(cx, &url).await?;
    // A raw request goes where its own request line and Host say: that URL is checked too.
    if let Some(raw) = &req.raw {
        let u = url::Url::parse(&url).map_err(|e| CallError::usage(format!("url: {e}")))?;
        let auth = match u.port() {
            Some(p) => format!("{}:{p}", u.host_str().unwrap_or_default()),
            None => u.host_str().unwrap_or_default().to_owned(),
        };
        match crate::egress::raw_request_urls(u.scheme(), &auth, raw) {
            // Every pipelined request, not only the first.
            Some(urls) => {
                for eff in &urls {
                    crate::egress::check_url(cx, eff)?;
                }
            }
            None if crate::egress::enforced(&cx.d, &cx.s) => {
                return Err(CallError::new(
                    "scope_blocked",
                    "raw request has no HTTP/1 request line, or its pipelined requests cannot be framed",
                    kage_rpc::exit::DAEMON,
                ));
            }
            None => {}
        }
    }
    // Enforced: dial the addresses the gate approves (no re-resolution in between), which
    // takes a direct mode. Rewrite rules and hooks need proxy mode, where the capture proxy
    // resolves and dials itself (and a map-remote rule can change the target): refused.
    if let Some(gate) = crate::egress::EgressGate::for_session(cx) {
        if req.apply_rules {
            return Err(CallError::new(
                "scope_blocked",
                "rewrite rules and hooks send through the capture proxy, whose dials scope.enforce cannot pin",
                kage_rpc::exit::DAEMON,
            )
            .with_hint("hooks: false while scope.enforce is on"));
        }
        req.resolve = Some(kage_intruder::gated_resolve(gate));
        // The bytes that go out (after the persona's lines and a probe's shape) are checked
        // again: caller or persona `Host`, framing headers and pipelined bodies included.
        req.wire_check = crate::egress::wire_check(cx);
        if req.mode == ReplayMode::Proxy {
            req.mode = ReplayMode::Auto;
        }
    }
    // A paused job spends nothing until it resumes.
    if let Some(j) = &cx.job {
        j.gate().await?;
    }
    spend_async(cx, 1).await?;
    let host = url::Url::parse(&url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    // Pace before taking a pool concurrency permit so pacer sleeps never hold a pool slot.
    if !host.is_empty() {
        let rps = rps.unwrap_or_else(|| cx.d.config.get().pacer.rps.unwrap_or(10.0));
        cx.d.pacer.acquire(&host, rps).await;
    }
    let pool =
        cx.d.pools
            .get(cx.job.as_ref().map_or("default", |j| j.pool.as_str()))?;
    let _permit = pool.acquire(&host, cx.job.as_deref()).await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let res =
        cx.d.traffic
            .replay(req, Some(deadline))
            .await
            .map_err(|e| match e {
                kage_proxy::ReplayError::Blocked { reason } => crate::egress::blocked(reason),
                e => CallError::runtime(format!("send: {e}")),
            })?;
    let retry_after = res
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("retry-after"))
        .map(|h| h.value.as_str());
    if let Some((wait, strikes)) =
        pool.observe(&host, u16::try_from(res.status).unwrap_or(0), retry_after)
    {
        crate::pools::backoff_event(
            &cx.d,
            &cx.s.id,
            &pool.name,
            &host,
            u16::try_from(res.status).unwrap_or(0),
            wait,
            strikes,
        );
    }
    Ok((res, probes, url))
}

/// Bytes `http::Uri` refuses in a path or query (plus the WHATWG path set); `%`, `?` and `#`
/// are kept.
const RAW_TARGET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// The URL a raw send dials and records: only its scheme and authority choose the connection
/// (the raw bytes go out as written), so a target `http::Uri` refuses is percent-encoded, and
/// one still refused (too long) falls back to the origin.
fn raw_dial_url(url: &str) -> String {
    let url = url.trim();
    if url.parse::<http::Uri>().is_ok() {
        return url.to_owned();
    }
    let at = url.find("://").map_or(0, |s| s + 3);
    let end = url[at..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| at + i);
    let (origin, rest) = url.split_at(end);
    let encoded = format!("{origin}{}", utf8_percent_encode(rest, RAW_TARGET));
    if encoded.parse::<http::Uri>().is_ok() {
        encoded
    } else {
        format!("{origin}/")
    }
}

/// `raw` split at its first empty line: the head (with its last line break) and the body after
/// the empty line; no body when there is no empty line. Line breaks may be CRLF or bare LF.
fn split_head(raw: &str) -> (&str, Option<&str>) {
    for (i, _) in raw.match_indices('\n') {
        let rest = &raw[i + 1..];
        let blank = if rest.starts_with('\n') {
            1
        } else if rest.starts_with("\r\n") {
            2
        } else {
            continue;
        };
        return (&raw[..=i], Some(&rest[blank..]));
    }
    (raw, None)
}

/// A raw request as sent, from its text as written and after placeholder expansion: the head's
/// line breaks become CRLF, the body's bytes stay as they are. When expansion changed the
/// body's length, a sole numeric `Content-Length` that measured the written body (and no
/// `Transfer-Encoding`) is updated; any other stated length is the caller's to keep.
fn wire_raw(written: &str, expanded: &str) -> String {
    let (head, body) = split_head(expanded);
    let mut out = head.replace("\r\n", "\n").replace('\n', "\r\n");
    let Some(body) = body else {
        return out;
    };
    let before = split_head(written).1.map_or(0, str::len);
    if body.len() != before
        && let Some(fixed) = with_length(&out, before, body.len())
    {
        out = fixed;
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

/// `head` (CRLF lines, request line first) with its `Content-Length` set to `to`, when it has
/// exactly one, stating `from`, and no `Transfer-Encoding`.
fn with_length(head: &str, from: usize, to: usize) -> Option<String> {
    let mut at = None;
    for (i, line) in head.split("\r\n").enumerate().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if at.is_some() || value.trim().parse::<usize>().ok() != Some(from) {
                return None;
            }
            at = Some(i);
        }
    }
    let at = at?;
    let lines: Vec<String> = head
        .split("\r\n")
        .enumerate()
        .map(|(i, line)| match line.split_once(':') {
            Some((name, _)) if i == at => format!("{name}: {to}"),
            _ => line.to_owned(),
        })
        .collect();
    Some(lines.join("\r\n"))
}

fn mode_of(a: &Args<'_>) -> Result<ReplayMode, CallError> {
    Ok(match a.str_or("mode", "proxy").as_str() {
        "proxy" => ReplayMode::Proxy,
        "auto" => ReplayMode::Auto,
        "raw" => ReplayMode::Raw,
        "fingerprint" => ReplayMode::Fingerprint,
        o => {
            return Err(CallError::usage(format!(
                "mode must be proxy, auto, raw or fingerprint, got {o:?}"
            )));
        }
    })
}

fn http_of(a: &Args<'_>) -> Result<Option<ReplayHttp>, CallError> {
    Ok(match a.str("http").as_deref() {
        None => None,
        Some("1.1" | "1") => Some(ReplayHttp::Http1),
        Some("2") => Some(ReplayHttp::Http2),
        Some("3") => Some(ReplayHttp::Http3),
        Some(o) => {
            return Err(CallError::usage(format!(
                "http must be 1.1, 2 or 3, got {o:?}"
            )));
        }
    })
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("http.send", Effect::Sends)
            .takes_secrets()
            .doc("Repeater: send a request as this session (recorded with origin=repeater, the session tag and the parent link) and return the new exchange with a response fingerprint (title, redirect, cookie names, words, notable headers), a diff against `diff` (or the parent) and the OAST probes its {{oast}} placeholders created. Placeholders {{acct:NAME.FIELD}}, {{secret:LABEL}}, {{oast[:label]}}, {{mail:BOX}} expand at send time; vault values are masked in later views. Out-of-scope targets are sent and warned about (scope-out event). Send as a persona to apply its headers and cookie jar.")
            .opt_arg("req", "Request", "the request (Exchange.to_req(), request(...), or a map)")
            .returns("Exchange")
            .example(r#"http.send(base.to_req().path("/api/users/2"), #{persona: "alice", diff: base.id})"#)
            .opts(&[
                ("from", "string", "exchange id/handle to start from (instead of req)"),
                ("url", "string", "target URL (replaces the request's)"),
                ("method", "string", "method"),
                ("path", "string", "replace the URL path (and query with ?)"),
                ("set_header", "array", "header lines `Name: value` to set"),
                ("del_header", "array", "header names to remove"),
                ("body", "string", "body"),
                ("raw", "string", "a verbatim HTTP/1 request (raw mode)"),
                ("persona", "string", "send as this persona"),
                ("mode", "string", "proxy (default), auto, raw, fingerprint"),
                ("http", "string", "1.1, 2 or 3 (direct modes)"),
                ("hooks", "bool", "apply rewrite rules and tamper hooks (proxy mode)"),
                ("diff", "string", "exchange to diff the response against (default: the parent)"),
                ("timeout", "int", "seconds (default 30)"),
            ])
            .enum_values("mode", &["proxy", "auto", "raw", "fingerprint"])
            .enum_values("http", &["1.1", "1", "2", "3"]),
        |cx: Cx, v| async move {
            let v = flatten_req_opts(v);
            // Options that came inside the request map skipped the registry's argument check:
            // check the flattened map (a misspelled `perona` must not send as nobody).
            let (desc, _) = cx.d.registry().handler("http.send")?;
            desc.check_args(&v)?;
            let a = Args::new("http.send", &v);
            let d = {
                let cx2 = cx.clone();
                let v2 = v.clone();
                tokio::task::spawn_blocking(move || {
                    let a = Args::new("http.send", &v2);
                    build_draft(&cx2, &a)
                })
                .await
                .map_err(|e| CallError::runtime(format!("handler panicked: {e}")))??
            };
            let parent = d.parent.clone();
            let timeout = Duration::from_secs(u64::try_from(a.i64_or("timeout", 30)?.clamp(1, 300)).unwrap_or(30));
            let (res, probes, url) = send_draft(&cx, d, SendOpts { persona: a.str("persona"), mode: mode_of(&a)?, http: http_of(&a)?, hooks: a.bool("hooks")?, origin: String::new(), timeout, rps: None, after_persona: None, raw_verbatim: false, refresh: true }).await?;
            let diff_base = a.str("diff").or_else(|| (!parent.is_empty()).then(|| parent.clone()));
            let headers: Vec<(String, String)> = res.headers.iter().map(|h| (h.name.clone(), h.value.clone())).collect();
            let id = res.exchange_id.clone();
            let mut out = json!({
                "id": id,
                "url": url,
                "s": res.status,
                "len": res.body.len(),
                "ms": res.duration_ms,
                "mode": res.mode_used.as_str(),
                "fp": fingerprint(&headers, &res.body),
            });
            if res.truncated {
                out["truncated"] = json!(true);
            }
            if !parent.is_empty() {
                out["parent"] = json!(parent);
            }
            if !probes.made.is_empty() {
                out["oast"] = probes.handles();
            }
            let cx2 = cx.clone();
            let (scope, diff) = blocking(cx2, move |cx| {
                let scope = scope_note(&cx, &url, &id);
                let diff = match (&diff_base, id.is_empty()) {
                    (Some(base), false) => diff_ids(&cx, &ex_id(&Args::new("diff", &json!({"id": base})), "id")?.id, &id).ok(),
                    _ => None,
                };
                Ok(json!({"scope": scope, "diff": diff}))
            })
            .await?
            .as_object()
            .map(|o| (o.get("scope").cloned(), o.get("diff").cloned()))
            .unwrap_or_default();
            if let Some(s) = scope.filter(|s| !s.is_null()) {
                if s == "out" {
                    out["warning"] = json!("target is out of scope (sent and recorded anyway)");
                }
                out["scope"] = s;
            }
            if let Some(d) = diff.filter(|d| !d.is_null()) {
                out["sim"] = d["similarity"].clone();
                out["diff"] = d;
            }
            if id_empty(&out) {
                out["note"] = json!("not recorded (tunneled host); the response is not in history");
            }
            let masked = cx.s.mask(&out.to_string());
            Ok(serde_json::from_str(&masked).unwrap_or(out))
        },
    );

    r.register(
        FnDesc::new("diff", Effect::Reads)
            .doc("Compares two recorded responses: similarity (0..1, masked Jaccard), body kind, status equality and changed JSON paths.")
            .arg("a", "any", "exchange id, handle or Exchange")
            .arg("b", "any", "exchange id, handle or Exchange")
            .returns("map")
            .opts(&[
                ("text_diff", "string", "line or word: unified text diff of the decoded bodies (result key `text`)"),
                ("context", "int", "context lines, default 3"),
                ("side", "string", "req or res (default res)"),
            ]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let id = |k: &str| -> Result<String, CallError> {
                    let raw = match v.get(k) {
                        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str).unwrap_or_default().to_owned(),
                        Some(Value::String(s)) => s.clone(),
                        _ => String::new(),
                    };
                    Ok(ex_id(&Args::new("diff", &json!({"id": raw})), "id")?.id)
                };
                let a = Args::new("diff", &v);
                let unit = match a.str("text_diff").as_deref() {
                    None => None,
                    Some("line") => Some(kage_diff::text::Unit::Line),
                    Some("word") => Some(kage_diff::text::Unit::Word),
                    Some(o) => return Err(CallError::usage(format!("text_diff must be line or word, got {o:?}"))),
                };
                let side = match a.str_or("side", "res").as_str() {
                    "req" => BodySide::Req,
                    "res" | "resp" => BodySide::Resp,
                    o => return Err(CallError::usage(format!("side must be req or res, got {o:?}"))),
                };
                let context = usize::try_from(a.i64_or("context", 3)?.clamp(0, 100)).unwrap_or(3);
                let (ia, ib) = (id("a")?, id("b")?);
                let mut out = diff_ids(&cx, &ia, &ib)?;
                if let Some(unit) = unit {
                    let body = |id: &str| -> Result<String, CallError> {
                        let b = cx.d.traffic.read_body(id, side, true, 0, DIFF_BODY).map_err(proxy_err)?;
                        Ok(String::from_utf8_lossy(&b.data).into_owned())
                    };
                    let td = kage_diff::text::text_diff(&body(&ia)?, &body(&ib)?, unit, context, 50);
                    out["text"] = serde_json::to_value(&td).unwrap_or_default();
                }
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("http.ws", Effect::Sends)
            .takes_secrets()
            .doc("WebSocket repeater, one shot: connect (handshake headers: every request header of `from`, then set_header; persona adds its cookies and auth), send messages in order, collect replies until idle, record the conversation. Messages are strings or maps {data, binary, delay_ms}; placeholders expand in the URL, headers and text messages. At most 200 sent and 500 received messages; each shown clipped to 512 bytes. To keep a connection open use ws.open.")
            .arg("url", "string", "ws:// or wss:// (or http(s)://) URL")
            .returns("map")
            .opts(&[
                ("messages", "array", "strings, or maps {data, binary, delay_ms}, to send"),
                ("set_header", "array", "handshake header lines"),
                ("from", "string", "exchange whose request headers seed the handshake"),
                ("persona", "string", "add this persona's cookies and auth"),
                ("idle_ms", "int", "stop after this much silence"),
                ("binary", "bool", "string messages are base64 binary frames"),
                ("delay_ms", "int", "wait before each string message (0-60000)"),
                ("timeout", "int", "whole conversation, ms (default 60000, 1000-300000)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("http.ws", &v);
            let raw_url = a.req_str("url")?;
            let mut messages = ws_messages(&a)?;
            let timeout = a.i64_or("timeout", 60_000)?;
            if !(1_000..=300_000).contains(&timeout) {
                return Err(CallError::usage(format!("timeout must be 1000 to 300000 ms, got {timeout}")));
            }
            let (url, headers, parent) = super::ws::handshake_headers(&cx, &a, &raw_url).await?;
            crate::egress::check(&cx, &super::ws::http_form(&url)).await?;
            // Placeholders in text messages.
            let texts: Vec<String> = messages
                .iter()
                .filter(|m| !m.binary)
                .filter_map(|m| String::from_utf8(m.data.clone()).ok())
                .collect();
            if !texts.is_empty() {
                let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
                let probes = oast_probes(&cx, &refs).await?;
                let cx2 = cx.clone();
                messages = tokio::task::spawn_blocking(move || -> Result<Vec<WsReplayMessage>, CallError> {
                    for m in &mut messages {
                        if m.binary {
                            continue;
                        }
                        let Ok(text) = std::str::from_utf8(&m.data) else { continue };
                        let e = super::expand::expand_text(&cx2, text, &probes)?;
                        cx2.s.remember_secrets(&e.secrets);
                        m.data = e.text.into_bytes();
                    }
                    Ok(messages)
                })
                .await
                .map_err(|e| CallError::runtime(e.to_string()))??;
            }
            spend_async(&cx, 1).await?;
            let res = cx
                .d
                .traffic
                .replay_ws(
                    WsReplayRequest {
                        url,
                        headers,
                        messages,
                        idle_ms: u64::try_from(a.i64_or("idle_ms", 0)?.max(0)).unwrap_or(0),
                        parent_id: parent,
                        tag: cx.s.tag.clone(),
                        resolve: crate::egress::EgressGate::for_session(&cx).map(kage_intruder::gated_resolve),
                        ..WsReplayRequest::default()
                    },
                    Some(tokio::time::Instant::now() + Duration::from_millis(u64::try_from(timeout).unwrap_or(60_000))),
                )
                .await
                .map_err(|e| CallError::runtime(format!("ws: {e}")))?;
            let msgs: Vec<Value> = res
                .messages
                .iter()
                .take(100)
                .map(|m| json!({"dir": m.direction, "text": kage_proxy::stream_tool_preview(m).chars().take(512).collect::<String>()}))
                .collect();
            Ok(json!({"id": res.exchange_id, "s": res.status, "sent": res.sent, "received": res.received, "closed": res.closed, "close_code": res.close_code, "ms": res.duration_ms, "messages": msgs}))
        },
    );
}

/// `http.ws` messages: strings (base64 when `binary`, each after `delay_ms`) or maps
/// `{data, binary, delay_ms}`. A single string is one message.
fn ws_messages(a: &Args<'_>) -> Result<Vec<WsReplayMessage>, CallError> {
    let binary = a.bool("binary")?;
    let delay = a.i64_or("delay_ms", 0)?;
    if !(0..=60_000).contains(&delay) {
        return Err(CallError::usage("delay_ms must be 0 to 60000"));
    }
    let items: Vec<Value> = match a.get("messages") {
        None => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(other) => vec![other.clone()],
    };
    if items.len() > kage_proxy::MAX_WS_REPLAY_MESSAGES {
        return Err(CallError::usage(format!(
            "at most {} messages",
            kage_proxy::MAX_WS_REPLAY_MESSAGES
        )));
    }
    let decode = |i: usize, s: &str| {
        STANDARD
            .decode(s.trim())
            .map_err(|_| CallError::usage(format!("messages[{i}] is not valid base64")))
    };
    items
        .iter()
        .enumerate()
        .map(|(i, item)| match item {
            Value::Object(m) => {
                let o = Args::new("http.ws", item);
                let bin = o.bool("binary")?;
                let data = m
                    .get("data")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CallError::usage(format!("messages[{i}] needs data")))?;
                let delay = o.i64_or("delay_ms", 0)?;
                if !(0..=60_000).contains(&delay) {
                    return Err(CallError::usage(format!(
                        "messages[{i}].delay_ms must be 0 to 60000"
                    )));
                }
                Ok(WsReplayMessage {
                    data: if bin {
                        decode(i, data)?
                    } else {
                        data.as_bytes().to_vec()
                    },
                    binary: bin,
                    delay_ms: u64::try_from(delay).unwrap_or(0),
                })
            }
            Value::String(text) => Ok(WsReplayMessage {
                data: if binary {
                    decode(i, text)?
                } else {
                    text.as_bytes().to_vec()
                },
                binary,
                delay_ms: u64::try_from(delay).unwrap_or(0),
            }),
            Value::Number(n) => Ok(WsReplayMessage {
                data: n.to_string().into_bytes(),
                binary: false,
                delay_ms: u64::try_from(delay).unwrap_or(0),
            }),
            _ => Err(CallError::usage(format!(
                "messages[{i}] must be a string or {{data, binary, delay_ms}}"
            ))),
        })
        .collect()
}

fn id_empty(v: &Value) -> bool {
    v["id"].as_str().is_none_or(str::is_empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_raw_dial_url_encodes_what_http_uri_refuses() {
        let cases = [
            (
                "https://a.test/?q=<script>alert(1)</script>",
                "https://a.test/?q=%3Cscript%3Ealert(1)%3C/script%3E".to_owned(),
            ),
            (
                "https://a.test/a`b\"c?x=\"y\"",
                "https://a.test/a%60b%22c?x=%22y%22".to_owned(),
            ),
            (
                " https://a.test/api/{id}?t={{7*7}} ",
                "https://a.test/api/{id}?t={{7*7}}".to_owned(),
            ),
            (
                &*format!("https://a.test/{}", "a".repeat(70_000)),
                "https://a.test/".to_owned(),
            ),
        ];
        for (input, want) in cases {
            let got = raw_dial_url(input);
            assert_eq!(got, want);
            assert!(got.parse::<http::Uri>().is_ok(), "{got}");
        }
    }

    #[test]
    fn draft_body_base64_keeps_bytes() {
        let d = Draft::from_json(&json!({"url": "http://a/", "body": "H4sI", "body_base64": true}))
            .expect("valid base64");
        assert_eq!(d.body, [0x1f, 0x8b, 0x08]);
        assert_eq!(
            Draft::from_json(&json!({"body": "!!", "body_base64": true}))
                .expect_err("invalid")
                .message,
            "req.body_base64: body is not valid base64"
        );
    }

    #[test]
    fn recorded_framing_headers_are_dropped() {
        assert_eq!(
            recorded_headers(
                "POST /x HTTP/1.1\nHost: a\nContent-Length: 5\nTransfer-Encoding: chunked\nX-A: 1\n"
            ),
            [("X-A".to_owned(), "1".to_owned())]
        );
    }

    #[test]
    fn single_map_send_flattens_options() {
        assert_eq!(
            flatten_req_opts(json!({"req": {"url": "https://t/", "persona": "alice"}})),
            json!({"req": {"url": "https://t/"}, "persona": "alice"})
        );
        assert_eq!(
            flatten_req_opts(
                json!({"req": {"url": "https://t/", "headers": [["A", "1"]], "timeout": 5}})
            ),
            json!({"req": {"url": "https://t/", "headers": [["A", "1"]]}, "timeout": 5}),
            "the request keeps its headers"
        );
        assert_eq!(
            flatten_req_opts(json!({"req": {"from": "1-a", "path": "/x"}})),
            json!({"from": "1-a", "path": "/x"})
        );
        let req = json!({"req": {"method": "GET", "url": "https://t/", "headers": [], "body": "", "parent": ""}});
        assert_eq!(flatten_req_opts(req.clone()), req);
        assert_eq!(
            Draft::from_json(&json!({"url": "https://t/"}))
                .expect("draft")
                .method,
            "GET"
        );
    }

    #[test]
    fn draft_headers_take_pairs_and_lines() {
        let d = Draft::from_json(&json!({"headers": [["A", "1"], "B: 2", ["C", 3], [4, "x"], 5]}))
            .expect("draft");
        let owned = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        assert_eq!(
            d.headers,
            [owned("A", "1"), owned("B", "2"), owned("C", "3")]
        );
    }

    #[test]
    fn ws_messages_take_strings_and_maps() {
        let msgs = |v: Value| ws_messages(&Args::new("http.ws", &v));
        let m = msgs(json!({"messages": ["{\"a\":1,\"b\":2}", {"data": "AAE=", "binary": true, "delay_ms": 5}]}))
            .expect("messages");
        assert_eq!(m.len(), 2, "a JSON text with commas stays one message");
        assert_eq!(m[0].data, br#"{"a":1,"b":2}"#);
        assert!(!m[0].binary);
        assert_eq!(
            (m[1].data.as_slice(), m[1].binary, m[1].delay_ms),
            (&[0u8, 1][..], true, 5)
        );
        let one = msgs(json!({"messages": "x,y"})).expect("one string");
        assert_eq!(one.len(), 1);
        let bin =
            msgs(json!({"messages": ["AAE="], "binary": true, "delay_ms": 7})).expect("binary");
        assert_eq!(
            (bin[0].data.as_slice(), bin[0].delay_ms),
            (&[0u8, 1][..], 7)
        );
        assert_eq!(
            msgs(json!({"messages": ["ok", "!!"], "binary": true}))
                .expect_err("bad base64")
                .message,
            "messages[0] is not valid base64"
        );
        assert!(
            msgs(json!({"messages": [{"binary": true}]})).is_err(),
            "a map needs data"
        );
        assert!(msgs(json!({"delay_ms": 60_001})).is_err());
        assert!(msgs(json!({})).expect("none").is_empty());
    }

    fn wire(written: &str, expanded: &str) -> String {
        wire_raw(written, expanded)
    }

    #[test]
    fn http_recorded_raw_relength_survives_send() {
        // Vault values expand when the draft is built: the send sees no length change left.
        let once = wire(
            "POST / HTTP/1.1\nContent-Length: 14\n\nk={{secret:x}}",
            "POST / HTTP/1.1\nContent-Length: 14\n\nk=hunter2",
        );
        assert!(once.contains("Content-Length: 9"), "{once}");
        assert_eq!(wire(&once, &once), once);
    }

    #[test]
    fn http_lf_body_keeps_its_bytes_and_length() {
        let raw = "POST /p HTTP/1.1\nHost: a\nContent-Length: 4\n\na\nb\n";
        assert_eq!(
            wire(raw, raw),
            "POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\na\nb\n"
        );
    }

    #[test]
    fn http_body_expansion_updates_the_length() {
        let written = "POST / HTTP/1.1\r\nHost: a\r\ncontent-length:  14\r\n\r\nk={{secret:x}}";
        let expanded = "POST / HTTP/1.1\r\nHost: a\r\ncontent-length:  14\r\n\r\nk=hunter2";
        assert_eq!(
            wire(written, expanded),
            "POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 9\r\n\r\nk=hunter2"
        );
    }

    #[test]
    fn http_bare_lf_body_is_sent_as_written() {
        // The first empty line ends the head even when its break mixes LF and CRLF.
        let raw = "POST / HTTP/1.1\nContent-Length: 5\n\r\na\n\nb\r";
        assert_eq!(
            wire(raw, raw),
            "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\na\n\nb\r"
        );
    }

    #[test]
    fn http_chunked_or_deliberate_lengths_are_kept() {
        let chunked = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 12\r\n\r\n{{secret:x}}";
        let sent = chunked.replace("{{secret:x}}", "hunter2");
        assert_eq!(
            wire(chunked, &sent),
            sent,
            "Transfer-Encoding frames the body"
        );
        let wrong = "POST / HTTP/1.1\r\nContent-Length: 99\r\n\r\n{{secret:x}}";
        let sent = wrong.replace("{{secret:x}}", "hunter2");
        assert_eq!(
            wire(wrong, &sent),
            sent,
            "a length that never measured the body"
        );
        let twice =
            "POST / HTTP/1.1\r\nContent-Length: 12\r\nContent-Length: 12\r\n\r\n{{secret:x}}";
        let sent = twice.replace("{{secret:x}}", "hunter2");
        assert_eq!(
            wire(twice, &sent),
            sent,
            "duplicate lengths are a deliberate test"
        );
    }

    #[test]
    fn http_head_without_body_is_normalised() {
        assert_eq!(
            wire("GET / HTTP/1.1\nHost: a\n", "GET / HTTP/1.1\nHost: a\n"),
            "GET / HTTP/1.1\r\nHost: a\r\n"
        );
        assert_eq!(
            wire("GET / HTTP/1.1\nHost: a\n\n", "GET / HTTP/1.1\nHost: a\n\n"),
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
        );
    }
}

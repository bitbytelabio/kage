//! `http.*` and `diff`: the Repeater with response fingerprints, diffs, placeholders, scope
//! warnings and request budgets.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_proxy::{
    BodySide, ReplayHeader, ReplayHttp, ReplayMode, ReplayRequest, ReplayResult, Version,
    WsReplayMessage, WsReplayRequest,
};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Map, Value, json};

use super::blocking;
use super::expand::{Probes, oast_probes};
use super::history::{ex_id, version_of};
use crate::daemon::{Cx, Daemon};
use crate::sessions::Session;
use crate::util::{exchange_err, proxy_err};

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
    /// What sensitive rules wrote to the requests whose redirect it follows
    /// ([`ReplayRequest::known`]).
    pub known: kage_proxy::Secrets,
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
            (Some(Value::String(b)), true) => STANDARD.decode(b.trim()).map_err(|_| {
                CallError::usage("req.body_base64: body is not valid base64")
                    .with_hint("encode raw bytes as standard base64, or omit body_base64 for text")
            })?,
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
            known: Default::default(),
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
    let request = (r.contains_key("url") || r.contains_key("raw")) && !r.contains_key("from");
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

/// Length of a `{{...}}` placeholder span starting at `s`, requiring non-empty interior with
/// no nested braces or whitespace.
fn placeholder_len(s: &str) -> Option<usize> {
    let rest = s.strip_prefix("{{")?;
    let mut len = 0;
    for (i, c) in rest.char_indices() {
        if c == '}' {
            return (rest[i..].starts_with("}}") && len > 0).then_some(2 + i + 2);
        }
        if c == '{' || c.is_whitespace() {
            return None;
        }
        len += c.len_utf8();
    }
    None
}

/// Replaces `url`'s path (and query when `new_path` contains `?`) while preserving `{{...}}`
/// placeholders verbatim — including a leading `{{...}}` origin such as `{{env:base}}/old`.
fn replace_url_path(url: &str, new_path: &str) -> Result<String, url::ParseError> {
    const DUMMY_ORIGIN: &str = "http://kage-ph-origin.invalid";
    let trimmed = url.trim();
    let mut next_idx = 0usize;
    let mut make_sentinel = |lower_only: bool| -> String {
        loop {
            let s = if lower_only {
                format!("kgph{next_idx}end")
            } else {
                format!("__KGPH{next_idx}__")
            };
            next_idx += 1;
            if !trimmed.contains(&s) && !new_path.contains(&s) {
                return s;
            }
        }
    };
    let mut swaps: Vec<(String, String)> = Vec::new();
    let mut swap_placeholders = |input: &str, lower_only: bool| -> String {
        if !input.contains("{{") {
            return input.to_owned();
        }
        let mut out = String::with_capacity(input.len());
        let mut i = 0;
        while i < input.len() {
            if input[i..].starts_with("{{")
                && let Some(len) = placeholder_len(&input[i..])
            {
                let ph = &input[i..i + len];
                let sentinel = make_sentinel(lower_only);
                out.push_str(&sentinel);
                swaps.push((sentinel, ph.to_owned()));
                i += len;
                continue;
            }
            let ch = input[i..].chars().next().expect("non-empty slice");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    };
    let (origin_ph, url_rest) = if trimmed.starts_with("{{")
        && let Some(len) = placeholder_len(trimmed)
        && {
            let after = &trimmed[len..];
            after.is_empty()
                || after.starts_with('/')
                || after.starts_with('?')
                || after.starts_with('#')
                || (after.starts_with(':') && !after.starts_with("://"))
        } {
        (Some(&trimmed[..len]), &trimmed[len..])
    } else {
        (None, trimmed)
    };
    let url_swapped = match origin_ph {
        Some(_) => format!("{DUMMY_ORIGIN}{}", swap_placeholders(url_rest, false)),
        None => swap_placeholders(url_rest, true),
    };
    let path_swapped = swap_placeholders(new_path, false);

    let mut u = url::Url::parse(&url_swapped)?;
    match path_swapped.split_once('?') {
        Some((path, q)) => {
            u.set_path(path);
            u.set_query(Some(q));
        }
        None => u.set_path(&path_swapped),
    }
    let mut out = u.to_string();
    if let Some(orig) = origin_ph
        && let Some(rest) = out.strip_prefix(DUMMY_ORIGIN)
    {
        out = format!("{orig}{rest}");
    }
    for (sentinel, ph) in swaps {
        out = out.replace(&sentinel, &ph);
    }
    Ok(out)
}

/// Builds the draft from `req`, `from` (+ patches) or `url`.
pub(crate) fn build_draft(cx: &Cx, a: &Args<'_>) -> Result<Draft, CallError> {
    draft_for(cx, a, false)
}

/// [`build_draft`]; with `fill` the headers sensitive rules write hold their placeholder, for
/// [`kage_proxy::MaskedRequest::fill`] to replace when the request is sent past the rules.
pub(crate) fn draft_for(cx: &Cx, a: &Args<'_>, fill: bool) -> Result<Draft, CallError> {
    let mut d = if let Some(r) = a.get("req") {
        Draft::from_json(r)?
    } else if a.get("from").is_some() {
        let h = ex_id(a, "from")?;
        let version = version_of(a, &h)?;
        let version =
            cx.d.traffic
                .request_version(&h.id, version)
                .map_err(|e| exchange_err(&h.id, e))?;
        let masked = if fill {
            cx.d.traffic
                .masked_request(&h.id, false)
                .map_err(|e| exchange_err(&h.id, e))?
        } else {
            None
        };
        let parts =
            cx.d.traffic
                .exchange_parts_at(&h.id, version)
                .map_err(|e| exchange_err(&h.id, e))?;
        let body =
            cx.d.traffic
                .read_body_at(&h.id, BodySide::Req, version, false, 0, 0)
                .map_err(|e| exchange_err(&h.id, e))?;
        Draft {
            method: parts.meta.method,
            url: parts.meta.url,
            headers: recorded_headers(&masked.map_or(parts.req_head, |m| m.head())),
            body: body.data,
            parent: h.id,
            raw: None,
            recorded: true,
            ..Draft::default()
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
    // On a recorded request only the caller's edits may name placeholders: collect non-vault
    // placeholders from the unexpanded edit BEFORE expanding vault values so literal `{{...}}`
    // inside a vault secret is never rescanned or double-expanded at send time.
    let recorded = d.recorded;
    let mut noted: Vec<String> = Vec::new();
    let mut mine = |t: String| -> Result<String, CallError> {
        if !recorded {
            return Ok(t);
        }
        for p in kage_vault::template::placeholders(&t) {
            let vault =
                p.starts_with("{{acct:") || p.starts_with("{{secret:") || p.starts_with("{{env:");
            if !vault && !noted.iter().any(|x| x == p) {
                noted.push(p.to_owned());
            }
        }
        let e = super::expand::expand_kinds(
            cx,
            &t,
            &super::expand::Probes::default(),
            super::expand::Kinds::VaultOnly,
        )?;
        cx.s.remember_secrets(&e.secrets);
        Ok(e.text)
    };
    if let Some(m) = a.str("method") {
        d.method = m.to_uppercase();
    }
    if let Some(u) = a.str("url") {
        d.url = mine(u)?;
    }
    if let Some(p) = a.str("path").map(&mut mine).transpose()? {
        d.url = replace_url_path(&d.url, &p).map_err(|e| {
            CallError::usage(format!("url: {e}")).with_hint("pass a full http:// or https:// URL")
        })?;
    }
    // A new body is framed by the sender: a recorded length, chunked coding or compression would lie.
    if a.get("body").is_some() {
        d.headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("transfer-encoding")
                && !k.eq_ignore_ascii_case("content-encoding")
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
        return Err(CallError::usage("the request has no URL").with_hint("pass req, from or url"));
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
    let content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map_or("", |(_, v)| v.as_str());
    let text = kage_charset::decode(content_type, body);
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

/// Decoded body, status (0 for requests) and content type of one side of a recorded exchange.
fn part_of(
    cx: &Cx,
    (id, version): (&str, Version),
    side: BodySide,
) -> Result<(u16, String, Vec<u8>), CallError> {
    let parts =
        cx.d.traffic
            .exchange_parts_at(id, version)
            .map_err(proxy_err)?;
    let (status, content_type) = match side {
        BodySide::Resp => {
            let meta = parts.meta;
            (u16::try_from(meta.status).unwrap_or(0), meta.content_type)
        }
        BodySide::Req => {
            let ct = parts
                .req_head
                .lines()
                .skip(1)
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-type")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            (0, ct)
        }
    };
    let b =
        cx.d.traffic
            .read_body_at(id, side, version, true, 0, DIFF_BODY)
            .map_err(proxy_err)?;
    Ok((status, content_type, b.data))
}

/// `kage_diff::compare` of two recorded exchanges on `side`.
fn diff_ids_side(
    cx: &Cx,
    a: (&str, Version),
    b: (&str, Version),
    side: BodySide,
) -> Result<Value, CallError> {
    let (sa, ca, ba) = part_of(cx, a, side)?;
    let (sb, cb, bb) = part_of(cx, b, side)?;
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

/// `kage_diff::compare` of two recorded responses.
pub(crate) fn diff_ids(cx: &Cx, a: &str, b: &str) -> Result<Value, CallError> {
    diff_ids_side(cx, (a, Version::Wire), (b, Version::Wire), BodySide::Resp)
}

/// A session's `budget.requests` cap. A cap above i64::MAX is as good as none, but still a
/// cap: saturated, never dropped.
pub(crate) fn budget_cap(s: &Session) -> Result<Option<i64>, CallError> {
    s.setting("budget.requests")
        .map(|v| {
            v.trim()
                .parse::<u64>()
                .map(|n| i64::try_from(n).unwrap_or(i64::MAX))
                .map_err(|_| {
                    CallError::usage(format!("budget.requests is not a number: {v}"))
                        .with_hint("kage session set budget.requests=N (empty = no cap)")
                })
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
    /// Browser profile id whose TLS hello fingerprint mode presents (instead of the parent
    /// exchange's).
    pub(crate) profile: Option<String>,
}

/// Expands placeholders in `d` once (minting any OAST probes, normalizing `raw` head line
/// endings and updating `Content-Length` if expansion changed body length) and returns an
/// already-expanded `Draft` (`recorded: true, placeholders: []`) plus its `Probes`.
async fn prepare_draft(cx: &Cx, d: Draft) -> Result<(Draft, Probes), CallError> {
    let probes = if d.recorded {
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
    let (expanded, secrets) = tokio::task::spawn_blocking(move || -> Result<_, CallError> {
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
        let url = ex(&d.url)?;
        // A body that is not text is sent byte-exact, never expanded.
        let body = match std::str::from_utf8(&d.body) {
            Ok(t) => ex(t)?.into_bytes(),
            Err(_) => d.body.clone(),
        };
        let mut headers = Vec::with_capacity(d.headers.len());
        for (k, v) in &d.headers {
            headers.push((k.clone(), ex(v)?));
        }
        let raw = match &d.raw {
            Some(r) => Some(wire_raw(r, &ex(r)?)),
            None => None,
        };
        Ok((
            Draft {
                method: d.method,
                url,
                headers,
                body,
                parent: d.parent,
                raw,
                recorded: true,
                placeholders: Vec::new(),
                known: d.known,
            },
            secrets,
        ))
    })
    .await
    .map_err(|e| CallError::runtime(e.to_string()))??;
    cx.s.remember_secrets(&secrets);
    Ok((expanded, probes))
}

/// Sends an already-prepared draft (zero placeholder expansion) and returns the replay result,
/// its probes, and the dialed URL.
async fn send_prepared(
    cx: &Cx,
    d: Draft,
    probes: Probes,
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
        raw_verbatim: _,
        refresh,
        profile,
    } = o;
    let rps = rps.or(cx.rps);
    let headers: Vec<ReplayHeader> = d
        .headers
        .into_iter()
        .map(|(name, value)| ReplayHeader { name, value })
        .collect();
    let raw = d.raw.map(String::into_bytes);
    let url = if raw.is_some() {
        raw_dial_url(&d.url)
    } else {
        d.url
    };
    let mode = if raw.is_some() && mode == ReplayMode::Proxy {
        ReplayMode::Raw
    } else {
        mode
    };
    let mut req = ReplayRequest {
        method: d.method,
        url: url.clone(),
        headers,
        body: d.body,
        apply_rules: hooks,
        mode,
        http_version: http,
        raw,
        macro_gate: (persona.is_some() && refresh).then(|| super::persona::macro_gate(cx)),
        macro_expand: persona.is_some().then(|| super::persona::macro_expand(cx)),
        macro_browser: persona
            .is_some()
            .then(|| super::browser_login::macro_browser(cx)),
        persona,
        profile,
        parent_id: d.parent,
        known: d.known,
        tag: cx.s.tag.clone(),
        origin,
        after_persona,
        ..ReplayRequest::default()
    };
    // What gets checked is where it goes, not a placeholder.
    let d = std::sync::Arc::clone(&cx.d);
    let req_back = tokio::task::spawn_blocking(move || {
        let done = d.traffic.put_back(&mut req);
        done.map(|()| req)
    });
    let mut req = req_back
        .await
        .map_err(|e| CallError::runtime(e.to_string()))?
        .map_err(proxy_err)?;
    let url = req.url.clone();
    crate::egress::check(cx, &url).await?;
    // The path a raw request asks that host for is checked too (and is the one a scan check's
    // request list shows).
    let mut raw_url = None;
    if let Some(raw) = &req.raw {
        let u = url::Url::parse(&url).map_err(|e| {
            CallError::usage(format!("url: {e}")).with_hint("pass a full http:// or https:// URL")
        })?;
        let host = &u[url::Position::BeforeHost..url::Position::AfterPort];
        raw_url = crate::egress::raw_request_url(u.scheme(), host, raw);
        if let Some(url) = &raw_url {
            crate::egress::check_url(cx, url)?;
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
        // The path in the bytes that go out (after the persona's lines and a probe's shape) is
        // checked again.
        req.wire_check = crate::egress::wire_check(cx);
        if req.mode == ReplayMode::Proxy {
            req.mode = ReplayMode::Auto;
        }
    }
    if let Some(p) = &req.persona {
        cx.d.traffic.sessions().snapshot(p).ok_or_else(|| {
            CallError::not_found(format!("persona {p}")).with_hint("kage persona ls")
        })?;
    }
    let pool =
        cx.d.pools
            .get(cx.job.as_ref().map_or("default", |j| j.pool.as_str()))?;
    let host = url::Url::parse(&url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    let rps = rps.unwrap_or_else(|| cx.d.config.get().pacer.rps.unwrap_or(10.0));
    // Before the budget: a paused job spends nothing until it resumes.
    let _permit = super::jobs::admit(&cx.d, &pool, &host, rps, cx.job.as_deref()).await?;
    spend_async(cx, 1).await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let known = req.known.clone();
    let shown = cx.sent.as_ref().map(|_| match &req.raw {
        Some(raw) => (raw_method(raw), raw_url.unwrap_or_else(|| url.clone())),
        None => (req.method.clone(), url.clone()),
    });
    let shown = shown.map(|(m, u)| (m, known.shown_url(&u)));
    let started = std::time::Instant::now();
    let res = match cx.d.traffic.replay(req, Some(deadline)).await {
        Ok(r) => r,
        Err(e) => {
            // A failed send still counts and shows in the scan's request log.
            if let (Some(sent), Some((method, shown_url))) = (&cx.sent, shown) {
                let mut log = sent
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                log.total += 1;
                if log.items.len() < crate::daemon::SENT_CAP {
                    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    log.items.push(json!({"x": null, "m": method, "url": shown_url, "s": 0, "len": 0, "ms": ms, "error": e.to_string()}));
                }
            }
            return Err(match e {
                kage_proxy::ReplayError::Blocked { reason } => crate::egress::blocked(reason),
                e => {
                    let hint = unanswered_hint(&known.shown_url(&url), &e);
                    CallError::runtime(format!("send: {e}")).with_hint(hint)
                }
            });
        }
    };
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
    if let (Some(sent), Some((method, shown_url))) = (&cx.sent, shown) {
        let mut log = sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.total += 1;
        if log.items.len() < crate::daemon::SENT_CAP {
            log.items.push(json!({"x": res.exchange_id, "m": method, "url": shown_url, "s": res.status, "len": res.body.len(), "ms": res.duration_ms}));
        }
    }
    Ok((res, probes, url))
}

/// The next step after a send to `url` failed with `e`; empty when it was not for want of an
/// answer.
fn unanswered_hint(url: &str, e: &kage_proxy::ReplayError) -> String {
    use kage_proxy::{ReplayError, ReplayFailure};
    let ReplayError::Failed { source, .. } = e else {
        return String::new();
    };
    let Ok(url) = url::Url::parse(url) else {
        return String::new();
    };
    let host = url.host_str().unwrap_or_default();
    let at = format!("{host}:{}", url.port_or_known_default().unwrap_or(0));
    let why = source.to_string().to_ascii_lowercase();
    let says = |words: &[&str]| words.iter().any(|w| why.contains(w));
    if matches!(source, ReplayFailure::Timeout | ReplayFailure::ReadTimeout)
        || says(&["timed out", "deadline exceeded"])
    {
        format!(
            "{at} gave no full answer in time: check host and port, or raise timeout (seconds, at most 300)"
        )
    } else if says(&["lookup", "resolve", "no address"]) {
        format!("no address found for {host}: check the name")
    } else if says(&["tls", "certificate", "handshake"]) {
        // What the capture proxy learned of the failure is not in `why`.
        let more = if says(&["handshake eof"]) {
            "; mode: \"auto\" names the server's error"
        } else {
            ""
        };
        format!("no TLS connection to {at}: use http:// if the port does not speak TLS{more}")
    } else {
        format!(
            "no answer from {at}: check host, port and scheme, and the upstream proxy if one is set (kage net show)"
        )
    }
}

/// The method of a raw request: its first word, ended by any whitespace.
fn raw_method(raw: &[u8]) -> String {
    let line = raw.trim_ascii_start();
    let end = line
        .iter()
        .position(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(line.len());
    String::from_utf8_lossy(&line[..end]).into_owned()
}

/// Sends a draft as the session (placeholders expanded, budget spent) and returns the
/// replay result and the expansion's probes.
pub(crate) async fn send_draft(
    cx: &Cx,
    d: Draft,
    o: SendOpts,
) -> Result<(ReplayResult, Probes, String), CallError> {
    // When `raw_verbatim` is set (e.g. `scan.probe`), `d.raw` is already expanded and sent
    // verbatim; recorded `d.url`/`d.body`/`d.headers` are not sent, so do not create orphan
    // OAST probes or expand target-written placeholders in them.
    let (prepared, probes) = if o.raw_verbatim {
        (d, Probes::default())
    } else {
        prepare_draft(cx, d).await?
    };
    send_prepared(cx, prepared, probes, o).await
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
            ))
            .with_hint("use proxy, auto, raw or fingerprint"));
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
            return Err(
                CallError::usage(format!("http must be 1.1, 2 or 3, got {o:?}"))
                    .with_hint("use 1.1, 2 or 3"),
            );
        }
    })
}

/// A `fingerprint` option: `source` (the browser of the parent exchange) or `profile:<id>`.
pub(crate) fn fingerprint_arg(a: &Args<'_>) -> Result<Option<String>, CallError> {
    let Some(f) = a.str("fingerprint").filter(|f| !f.is_empty()) else {
        return Ok(None);
    };
    if f != "source" && !f.starts_with("profile:") {
        return Err(
            CallError::usage("fingerprint must be source or profile:<id>")
                .with_hint("list profiles with kage http profiles"),
        );
    }
    Ok(Some(f))
}

/// The mode and browser profile of an `http.send` `fingerprint` value for `d`.
fn fingerprint_send(
    f: Option<&str>,
    d: &Draft,
    mode: ReplayMode,
) -> Result<(ReplayMode, Option<String>), CallError> {
    let Some(f) = f else {
        return Ok((mode, None));
    };
    if !d.url.trim().to_ascii_lowercase().starts_with("https://") {
        return Err(CallError::usage("fingerprint needs an https target")
            .with_hint("omit fingerprint for plain http:// URLs"));
    }
    match f.strip_prefix("profile:") {
        Some(id) => Ok((ReplayMode::Fingerprint, Some(id.to_owned()))),
        None if d.parent.is_empty() => Err(CallError::usage(
            "fingerprint source needs from (the exchange whose browser to mimic)",
        )
        .with_hint("pass from: ID, or use fingerprint: \"profile:<id>\" from kage http profiles")),
        None => Ok((ReplayMode::Fingerprint, None)),
    }
}

/// A response's status line and headers as received, as HTTP/1 text, for redirect resolution.
pub(crate) fn response_head(r: &ReplayResult) -> String {
    let mut s = format!("HTTP/1.1 {} x\r\n", r.status);
    for h in r.received_headers() {
        s.push_str(&h.name);
        s.push_str(": ");
        s.push_str(&h.value);
        s.push_str("\r\n");
    }
    s.push_str("\r\n");
    s
}

/// Statuses whose `Location` a redirect follows.
const REDIRECTS: [i32; 5] = [301, 302, 303, 307, 308];

/// One send of a followed chain: its exchange, status and URL.
struct Hop {
    id: String,
    status: i32,
    url: String,
}

/// `http.send_group` modes.
const GROUP_MODES: &[&str] = &["sequence", "parallel", "single_packet"];

/// The endpoint every request of a single-packet group shares; usage error when they differ.
fn shared_endpoint(endpoints: &[String]) -> Result<String, CallError> {
    let first = endpoints.first().cloned().unwrap_or_default();
    if endpoints.iter().any(|e| *e != first) {
        return Err(CallError::usage(
            "single_packet requests must share one endpoint (scheme://host:port)",
        )
        .with_hint("use mode: \"parallel\" for different hosts or schemes"));
    }
    Ok(first)
}

/// Parses an HTTP/1.1 redirect request into a structured [`Draft`] (`raw: None`, framing
/// headers stripped) so proxy-mode sends with `hooks: true` can follow redirects.
fn structured_redirect_draft(next: &str, next_url: String, parent: String) -> Draft {
    let (head, body) = split_head(next);
    let mut lines = head.lines();
    let method = lines
        .next()
        .and_then(|l| l.split_whitespace().next())
        .filter(|m| !m.is_empty())
        .unwrap_or("GET")
        .to_owned();
    let to = url::Url::parse(&next_url);
    let own_host = to.as_ref().map_or("", |to| {
        &to[url::Position::BeforeHost..url::Position::AfterPort]
    });
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .filter(|(k, v)| {
            // A `Host` that is not the URL's is one the sender set.
            !(k.eq_ignore_ascii_case("host") && v == own_host)
                && !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("transfer-encoding")
        })
        .collect();
    Draft {
        method,
        url: next_url,
        headers,
        body: body.unwrap_or_default().as_bytes().to_vec(),
        parent,
        raw: None,
        recorded: true,
        ..Draft::default()
    }
}

/// Per-hop replay mode/profile for redirect following: downgrades `Fingerprint` to `Raw`
/// without a profile when an `https://` target redirects to plain `http://`.
fn redirect_hop_mode(
    mode: ReplayMode,
    profile: Option<String>,
    url: &str,
) -> (ReplayMode, Option<String>) {
    if mode == ReplayMode::Fingerprint && !url.trim().to_ascii_lowercase().starts_with("https://") {
        (ReplayMode::Raw, None)
    } else {
        (mode, profile)
    }
}

/// A group item's request text as sent: placeholders expanded FIRST (on a recorded request only
/// the caller's), then rendered as CRLF HTTP/1.1, returning `(text, endpoint, expanded_url, probes)`.
async fn group_text(cx: &Cx, d: Draft) -> Result<(String, String, String, Probes), CallError> {
    let (expanded, probes) = prepare_draft(cx, d).await?;
    let (text, endpoint) = super::redirects::raw_request(&expanded)?;
    Ok((text, endpoint, expanded.url, probes))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("http.send", Effect::Sends)
            .takes_secrets()
            .doc("Send a request as this session (recorded as origin=repeater with session tag and parent link) and return the new exchange. Returns {id, url, s, len, ms, mode, fp, sim?, diff?, view?, oast?, redirects?, put_back?, warning?, scope?, truncated?, note?}; `fp` has {words, title?, redirect?, set_cookies?, headers?}. Placeholders {{acct:NAME.FIELD}}, {{secret:LABEL}}, {{oast[:label]}} and {{mail:BOX}} expand once at send time; vault values stay masked in later views. A request no server answers (refused, no such name, no TLS, timeout) fails with code `runtime`. Out-of-scope targets still send with a `scope-out` warning; `<sensitive>` placeholders from masked exchanges are restored automatically (`put_back` names them, never the values).")
            .opt_arg("req", "Request", "Exchange.to_req(), request(...), or a request/options map")
            .returns("Exchange")
            .example(r#"let r = http.send(base.to_req().path("/api/users/2"), #{persona: "alice", diff: base.id, show: 4096}); r.s"#)
            .opts(&[
                ("from", "string", "exchange id or kage://ex/ handle to replay from"),
                ("version", "string", "with from: wire (default), original (before edits) or edited (same as wire for requests)"),
                ("url", "string", "target URL (overrides req/from)"),
                ("method", "string", "HTTP method (default GET)"),
                ("path", "string", "replace URL path (and query when it has ?)"),
                ("set_header", "array", "header lines `Name: value` to set"),
                ("del_header", "array", "header names to remove"),
                ("body", "string", "request body"),
                ("raw", "string", "verbatim HTTP/1 request (switches to raw mode)"),
                ("persona", "string", "apply this persona's cookies and auth"),
                ("mode", "string", "proxy (default), auto, raw or fingerprint"),
                ("http", "string", "1.1, 2 or 3 (direct modes)"),
                ("hooks", "bool", "apply rewrite rules and tamper hooks (proxy mode)"),
                ("diff", "string", "exchange id to diff response against (default: parent)"),
                ("show", "int", "include fenced response view with up to N body bytes (1-65536)"),
                ("timeout", "int", "seconds (default 30, 1-300)"),
                ("fingerprint", "string", "source (from's browser) or profile:<id> (http.profiles); https only"),
                ("follow_redirects", "string", "never (default), on_site, in_scope or always (each hop recorded)"),
                ("max_redirects", "int", "max 3xx hops followed (default 10, 1-10)"),
            ])
            .enum_values("version", super::history::VERSIONS)
            .enum_values("mode", &["proxy", "auto", "raw", "fingerprint"])
            .enum_values("http", &["1.1", "1", "2", "3"])
            .enum_values("follow_redirects", &["never", "on_site", "in_scope", "always"]),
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
            // Validate all send options BEFORE expanding hop 1 so bad arguments never mint OAST
            // probes or consume one-time OTP/recovery codes.
            let show = a
                .i64("show")?
                .map(|n| {
                    if n <= 0 {
                        return Err(CallError::usage(
                            "show must be a positive byte count (1-65536)",
                        )
                        .with_hint("e.g. show: 4096"));
                    }
                    Ok(usize::try_from(n.min(kage_view::MAX_CLIP as i64))
                        .unwrap_or(kage_view::MAX_CLIP))
                })
                .transpose()?;
            if a.str("diff").is_some() {
                ex_id(&a, "diff")?;
            }
            let base_mode = mode_of(&a)?;
            let http = http_of(&a)?;
            let hooks = a.bool("hooks")?;
            let fp = fingerprint_arg(&a)?;
            if fp.as_deref() == Some("source") && d.parent.is_empty() {
                return Err(CallError::usage(
                    "fingerprint source needs from (the exchange whose browser to mimic)",
                )
                .with_hint("pass from: ID, or use fingerprint: \"profile:<id>\" from kage http profiles"));
            }
            let _ = super::redirects::redirects_of(&cx, &a, "")?;
            let persona = a.str("persona");
            let (expanded, probes) = prepare_draft(&cx, d).await?;
            let (mode, profile) = fingerprint_send(fp.as_deref(), &expanded, base_mode)?;
            let endpoint = url::Url::parse(&expanded.url).map(|u| super::redirects::endpoint_of(&u)).unwrap_or_default();
            let follow = super::redirects::redirects_of(&cx, &a, &endpoint)?;
            let origin = endpoint.clone();
            let mut draft = follow.as_ref().map(|_| expanded.clone());
            let hop_opts = |mode: ReplayMode, profile: Option<String>, persona: Option<String>, raw_verbatim: bool| SendOpts {
                persona,
                mode,
                http,
                hooks,
                origin: String::new(),
                timeout,
                rps: None,
                after_persona: None,
                raw_verbatim,
                refresh: true,
                profile,
            };
            let hop1_verbatim = expanded.raw.is_some();
            let (mut res, probes, mut url) = send_prepared(
                &cx,
                expanded,
                probes,
                hop_opts(mode, profile.clone(), persona.clone(), hop1_verbatim),
            )
            .await?;
            let mut hops = vec![Hop { id: res.exchange_id.clone(), status: res.status, url: url.clone() }];
            let mut follow_note = None;
            if let (Some(policy), Some(draft)) = (&follow, draft.as_mut()) {
                draft.url.clone_from(&url);
                let (d, id) = (std::sync::Arc::clone(&cx.d), parent.clone());
                let masked = tokio::task::spawn_blocking(move || d.traffic.masked_request(&id, true))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?
                    .map_err(proxy_err)?;
                let hop_parent = if res.exchange_id.is_empty() { parent.clone() } else { res.exchange_id.clone() };
                while REDIRECTS.contains(&res.status) {
                    if hops.len() > policy.max as usize {
                        follow_note = Some(format!("stopped at max_redirects {}", policy.max));
                        break;
                    }
                    if matches!(res.status, 301..=303)
                        && !draft.method.eq_ignore_ascii_case("HEAD")
                        && draft.raw.is_none()
                    {
                        draft.body.clear();
                    }
                    let Ok((sent, endpoint)) = super::redirects::raw_request(draft) else {
                        follow_note = Some("redirect not followed: the request body is not text".to_owned());
                        break;
                    };
                    let Some((next_url, next)) = kage_intruder::redirect(&sent, &response_head(&res), &endpoint) else {
                        break;
                    };
                    if !(policy.allow)(&next_url) {
                        let next_url = res.secrets.shown_url(&next_url);
                        follow_note = Some(format!("redirect to {next_url} not followed ({})", a.str_or("follow_redirects", "never")));
                        break;
                    }
                    *draft = if hooks {
                        structured_redirect_draft(&next, next_url, hop_parent.clone())
                    } else {
                        Draft {
                            method: next.split(' ').next().unwrap_or("GET").to_owned(),
                            url: next_url,
                            raw: Some(next),
                            parent: hop_parent.clone(),
                            recorded: true,
                            placeholders: Vec::new(),
                            ..Draft::default()
                        }
                    };
                    // The persona's headers go to its own origin only (its cookies are
                    // domain-matched anyway).
                    let same_origin = url::Url::parse(&draft.url)
                        .is_ok_and(|u| super::redirects::endpoint_of(&u) == origin);
                    // `draft` keeps the placeholders: what a sensitive rule writes is filled in
                    // for each hop, only where the rule sends it.
                    let mut hop = draft.clone();
                    hop.known = res.secrets.clone();
                    if let Some(m) = &masked
                        && let Some(raw) = hop.raw.take()
                    {
                        let raw = m.fill(raw.into_bytes(), &hop.url).map_err(CallError::usage)?;
                        hop.raw = Some(String::from_utf8_lossy(&raw).into_owned());
                    }
                    let hop_persona = persona.clone().filter(|_| same_origin);
                    let (hop_mode, hop_profile) = redirect_hop_mode(mode, profile.clone(), &draft.url);
                    let (r, _, u) = send_prepared(
                        &cx,
                        hop,
                        Probes::default(),
                        hop_opts(hop_mode, hop_profile, hop_persona, draft.raw.is_some()),
                    )
                    .await
                    .map_err(|e| CallError { message: res.secrets.shown(e.message.clone()), ..e })?;
                    let shown = r.secrets.shown_url(&u);
                    hops.push(Hop { id: r.exchange_id.clone(), status: r.status, url: shown.clone() });
                    (res, url) = (r, shown);
                }
            }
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
            if !res.put_back.is_empty() {
                out["put_back"] = json!(res.put_back);
            }
            if !parent.is_empty() {
                out["parent"] = json!(parent);
            }
            if !probes.made.is_empty() {
                out["oast"] = probes.handles();
            }
            if follow.is_some() {
                out["redirects"] = hops.iter().map(|h| json!({"id": h.id, "s": h.status, "url": h.url})).collect();
                if let Some(n) = &follow_note {
                    out["note"] = json!(n);
                }
            }
            let earlier: Vec<(String, String)> = hops[..hops.len() - 1].iter().map(|h| (h.url.clone(), h.id.clone())).collect();
            let cx2 = cx.clone();
            let (scope, diff, view) = blocking(cx2, move |cx| {
                for (u, i) in &earlier {
                    scope_note(&cx, u, i);
                }
                let scope = scope_note(&cx, &url, &id);
                // The request went out: what fails from here on must not hide its result.
                let diff = match (&diff_base, id.is_empty()) {
                    (Some(base), false) => ex_id(&Args::new("diff", &json!({"id": base})), "id")
                        .and_then(|base| diff_ids(&cx, &base.id, &id))
                        .ok(),
                    _ => None,
                };
                let view = match (show, id.is_empty()) {
                    (Some(max), false) => Some(super::history::show_exchange(
                        &cx,
                        super::history::ShowParams {
                            id: &id,
                            version: Version::Wire,
                            part: "resp",
                            max,
                            grep: None,
                            context: 2,
                            range: None,
                            headers: kage_view::HeadersMode::All,
                            decode: true,
                            views: true,
                            reveal: false,
                            proto: None,
                            message: None,
                        },
                    )
                    .unwrap_or_else(|e| format!("[not shown: {}]", e.message))),
                    _ => None,
                };
                Ok(json!({"scope": scope, "diff": diff, "view": view}))
            })
            .await?
            .as_object()
            .map(|o| {
                (
                    o.get("scope").cloned(),
                    o.get("diff").cloned(),
                    o.get("view").cloned(),
                )
            })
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
            if let Some(v) = view.filter(|v| !v.is_null()) {
                out["view"] = v;
            }
            if id_empty(&out) {
                let why = if out["url"].as_str().is_some_and(|u| u.starts_with("https:")) {
                    "not recorded (tunneled host)"
                } else {
                    "not recorded"
                };
                out["note"] = json!(format!("{why}; the response is not in history"));
            }
            Ok(cx.d.mask_output(&cx.s, out))
        },
    );

    r.register(
        FnDesc::new("http.send_group", Effect::Sends)
            .takes_secrets()
            .doc("Send 2-50 requests together as one group (origin=repeater). `mode`: sequence (default), parallel (separate connections), or single_packet (one endpoint, released together: HTTP/2/3 last frames in one packet, or HTTP/1.1 last byte per connection). Returns {mode, group, items: [{i, id, s, ms, len, order?, error?}], oast?, label?} in request order (`order` is arrival rank for single_packet).")
            .example(r#"http.send_group([#{raw: a, url: u}, #{raw: b, url: u}], #{mode: "single_packet"})"#)
            .arg("requests", "array", "2-50 maps with http.send request keys (raw, url, method, set_header, body, from)")
            .opts(&[
                ("mode", "string", "sequence (default), parallel or single_packet"),
                ("http", "string", "1.1, 2 or 3 (single_packet default: 2)"),
                ("persona", "string", "apply this persona's cookies and auth"),
                ("timeout", "int", "seconds (default 30, 1-300)"),
                ("label", "string", "label echoed in the reply"),
            ])
            .enum_values("mode", GROUP_MODES)
            .enum_values("http", &["1.1", "1", "2", "3"]),
        |cx: Cx, v| async move {
            let a = Args::new("http.send_group", &v);
            let items = match a.get("requests") {
                Some(Value::Array(items)) if (2..=50).contains(&items.len()) => items.clone(),
                Some(Value::Array(_)) => {
                    return Err(CallError::usage("requests holds 2 to 50 requests")
                        .with_hint("pass between 2 and 50 request maps"));
                }
                _ => {
                    return Err(CallError::usage("requests must be an array of request maps")
                        .with_hint("e.g. [#{url: \"https://t.com/a\"}, #{url: \"https://t.com/b\"}]"));
                }
            };
            let mode = a.str_or("mode", "sequence");
            let http = http_of(&a)?;
            let persona = a.str("persona");
            let timeout = Duration::from_secs(u64::try_from(a.i64_or("timeout", 30)?.clamp(1, 300)).unwrap_or(30));
            let drafts = {
                let cx2 = cx.clone();
                tokio::task::spawn_blocking(move || {
                    items
                        .iter()
                        .enumerate()
                        .map(|(i, item)| {
                            if !item.is_object() {
                                return Err(CallError::usage(format!("requests[{i}] is not a map"))
                                    .with_hint("each item needs http.send keys, e.g. #{url, method, body}"));
                            }
                            build_draft(&cx2, &Args::new("http.send_group", item))
                                .map_err(|e| CallError::usage(format!("requests[{i}]: {}", e.message)))
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .await
                .map_err(|e| CallError::runtime(format!("handler panicked: {e}")))??
            };
            let send_mode = if http.is_some() { ReplayMode::Auto } else { ReplayMode::Proxy };
            let opts = || SendOpts { persona: persona.clone(), mode: send_mode, http, hooks: false, origin: String::new(), timeout, rps: None, after_persona: None, raw_verbatim: false, refresh: true, profile: None };
            let item = |i: usize, r: Result<(ReplayResult, Probes, String), CallError>| match r {
                Ok((res, _, _)) => json!({"i": i, "id": res.exchange_id, "s": res.status, "ms": res.duration_ms, "len": res.body.len()}),
                Err(e) => json!({"i": i, "error": e.message}),
            };
            let mut out: Vec<Value> = Vec::with_capacity(drafts.len());
            let mut oast_handles: Vec<Value> = Vec::new();
            let mut collect_probes = |probes: &Probes| {
                if let Value::Array(arr) = probes.handles() {
                    oast_handles.extend(arr);
                }
            };
            match mode.as_str() {
                "sequence" => {
                    for (i, d) in drafts.into_iter().enumerate() {
                        let r = send_draft(&cx, d, opts()).await;
                        // A spent budget stops the group; other errors stay on their item.
                        if let Err(e) = &r && e.code == "budget" {
                            return Err(e.clone());
                        }
                        if let Ok((_, ref probes, _)) = r {
                            collect_probes(probes);
                        }
                        out.push(item(i, r));
                    }
                }
                "parallel" => {
                    let sends = drafts.into_iter().map(|d| send_draft(&cx, d, opts()));
                    for (i, r) in futures_util::future::join_all(sends).await.into_iter().enumerate() {
                        if let Ok((_, ref probes, _)) = r {
                            collect_probes(probes);
                        }
                        out.push(item(i, r));
                    }
                }
                "single_packet" => {
                    let mut texts = Vec::with_capacity(drafts.len());
                    let mut endpoints = Vec::with_capacity(drafts.len());
                    let mut parents = Vec::with_capacity(drafts.len());
                    for d in drafts {
                        parents.push(d.parent.clone());
                        let (t, e, expanded_url, probes) = group_text(&cx, d).await?;
                        crate::egress::check(&cx, &expanded_url).await?;
                        collect_probes(&probes);
                        texts.push(t);
                        endpoints.push(e);
                    }
                    let endpoint = shared_endpoint(&endpoints)?;
                    let engine = match http {
                        Some(ReplayHttp::Http3) => "http3",
                        Some(ReplayHttp::Http1) => "threaded",
                        _ => "http2",
                    };
                    for p in super::jobs::single_packet(&cx, texts, parents, endpoint, engine, persona.clone(), timeout).await? {
                        let mut v = json!({"i": p.i, "order": p.order, "id": p.id, "s": p.status, "ms": p.ms, "len": p.length});
                        if !p.error.is_empty() {
                            v["error"] = json!(p.error);
                        }
                        out.push(v);
                    }
                }
                o => {
                    return Err(CallError::usage(format!("mode must be sequence, parallel or single_packet, got {o:?}"))
                        .with_hint("use sequence, parallel or single_packet"));
                }
            }
            let group = out.first().and_then(|v| v.get("id")).cloned().unwrap_or(Value::Null);
            let mut reply = json!({"mode": mode, "group": group, "items": out});
            if !oast_handles.is_empty() {
                reply["oast"] = Value::Array(oast_handles);
            }
            if let Some(l) = a.str("label") {
                reply["label"] = json!(l);
            }
            Ok(cx.d.mask_output(&cx.s, reply))
        },
    );

    r.register(
        FnDesc::new("http.profiles", Effect::Reads)
            .doc("List browser TLS/HTTP2 profiles for `fingerprint: \"profile:<id>\"` on http.send, ws.open and Intruder jobs. Returns {items: [{id, browser, version, os, user_agent, has_quic, latest}]} (empty with `note` if built without browser-fingerprint).")
            .example(r#"http.profiles().items.filter(|p| p.latest)"#)
            .returns("map"),
        |_cx: Cx, _v| async move {
            #[cfg(feature = "browser-fingerprint")]
            {
                Ok(json!({"items": kage_engine::browser_profiles()}))
            }
            #[cfg(not(feature = "browser-fingerprint"))]
            {
                Ok(json!({"items": [], "note": "built without browser-fingerprint"}))
            }
        },
    );

    r.register(
        FnDesc::new("diff", Effect::Reads)
            .doc("Compare two recorded responses (or requests via `side: \"req\"`, or versions via `?version=original|edited`). Returns {similarity (0..1 masked Jaccard), kind, status_equal, changed (up to 50 JSON path=value entries), text?}.")
            .arg("a", "any", "exchange id, handle or Exchange")
            .arg("b", "any", "exchange id, handle or Exchange")
            .returns("map")
            .example(r#"diff(a.id, b.id, #{text_diff: "line"}).similarity"#)
            .opts(&[
                ("text_diff", "string", "line or word: add unified text diff under `text`"),
                ("context", "int", "unified diff context lines (default 3, 0-100)"),
                ("side", "string", "req, res or resp (default res)"),
            ])
            .enum_values("text_diff", &["line", "word"])
            .enum_values("side", &["req", "res", "resp"]),
        |cx: Cx, v| {
            blocking(cx, move |cx| {
                let id = |k: &str| -> Result<(String, Version), CallError> {
                    let raw = match v.get(k) {
                        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str).unwrap_or_default().to_owned(),
                        Some(Value::String(s)) => s.clone(),
                        _ => String::new(),
                    };
                    let raw = json!({"id": raw});
                    let a = Args::new("diff", &raw);
                    let h = ex_id(&a, "id")?;
                    let version = version_of(&a, &h)?;
                    Ok((h.id, version))
                };
                let a = Args::new("diff", &v);
                let unit = match a.str("text_diff").as_deref() {
                    None => None,
                    Some("line") => Some(kage_diff::text::Unit::Line),
                    Some("word") => Some(kage_diff::text::Unit::Word),
                    Some(o) => {
                        return Err(CallError::usage(format!("text_diff must be line or word, got {o:?}"))
                            .with_hint("use line or word"));
                    }
                };
                let side = match a.str_or("side", "res").as_str() {
                    "req" => BodySide::Req,
                    "res" | "resp" => BodySide::Resp,
                    o => {
                        return Err(CallError::usage(format!("side must be req or res, got {o:?}"))
                            .with_hint("use req, res or resp"));
                    }
                };
                let context = usize::try_from(a.i64_or("context", 3)?.clamp(0, 100)).unwrap_or(3);
                let (a, b) = (id("a")?, id("b")?);
                let (a, b) = ((a.0.as_str(), a.1), (b.0.as_str(), b.1));
                let mut out = diff_ids_side(&cx, a, b, side)?;
                if let Some(unit) = unit {
                    let body = |(id, version)| -> Result<String, CallError> {
                        let b = cx.d.traffic.read_body_at(id, side, version, true, 0, DIFF_BODY).map_err(|e| exchange_err(id, e))?;
                        Ok(b.text().into_owned())
                    };
                    let td = kage_diff::text::text_diff(&body(a)?, &body(b)?, unit, context, 50);
                    out["text"] = serde_json::to_value(&td).unwrap_or_default();
                }
                Ok(out)
            })
        },
    );

    r.register(
        FnDesc::new("http.ws", Effect::Sends)
            .takes_secrets()
            .doc("Send a one-shot WebSocket conversation, collect replies until idle and record it. Handshake copies `from`'s headers, then `set_header` and `persona` cookies/auth; placeholders expand in URL, headers and text frames. Caps: 200 sent, 500 received; reply shows first 100 clipped to 512 bytes (use ws.open for persistent sockets). Returns {id, s, sent, received, closed, close_code, ms, messages: [{dir, text}]}.")
            .arg("url", "string", "ws://, wss:// or http(s):// URL")
            .returns("map")
            .example(r#"http.ws("wss://app.t.com/ws", #{messages: [`{"op":"ping"}`], persona: "alice", idle_ms: 500}).messages"#)
            .opts(&[
                ("messages", "array", "strings or maps {data, binary, delay_ms} to send"),
                ("set_header", "array", "handshake header lines `Name: value`"),
                ("from", "string", "exchange whose request headers seed the handshake"),
                ("persona", "string", "add this persona's cookies and auth"),
                ("idle_ms", "int", "stop after this much silence in ms (default 2000, max 30000; 0 uses default)"),
                ("binary", "bool", "treat string messages as base64 binary frames"),
                ("delay_ms", "int", "wait before each string message in ms (default 0, 0-60000)"),
                ("timeout", "int", "total conversation ms (default 60000, 1000-300000)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("http.ws", &v);
            let raw_url = a.req_str("url")?;
            let mut messages = ws_messages(&a)?;
            let timeout = a.i64_or("timeout", 60_000)?;
            if !(1_000..=300_000).contains(&timeout) {
                return Err(CallError::usage(format!("timeout must be 1000 to 300000 ms, got {timeout}"))
                    .with_hint("pass timeout in milliseconds, e.g. timeout: 30000"));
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
            let pairs = (!cx.s.reveal_always())
                .then(|| cx.d.mask_pairs(&cx.s))
                .filter(|p| !p.is_empty());
            let msgs: Vec<Value> = res
                .messages
                .iter()
                .take(100)
                .map(|m| json!({"dir": m.direction, "text": ws_message_preview(m, pairs.as_deref())}))
                .collect();
            Ok(json!({"id": res.exchange_id, "s": res.status, "sent": res.sent, "received": res.received, "closed": res.closed, "close_code": res.close_code, "ms": res.duration_ms, "messages": msgs}))
        },
    );
}

/// Preview of one `http.ws` message, vault-masked before hex/text clipping when `pairs` is set.
fn ws_message_preview(m: &kage_proxy::StreamMessage, pairs: Option<&[(String, String)]>) -> String {
    /// Half of `kage_proxy`'s `TOOL_STREAM_PREVIEW` (1024): hex-encoding doubles byte length.
    const HEX_CLIP: usize = 512;
    let Some(p) = pairs.filter(|p| !p.is_empty()) else {
        return kage_proxy::stream_tool_preview(m)
            .chars()
            .take(512)
            .collect();
    };
    if m.encoding == "base64" {
        let raw = STANDARD.decode(&m.payload).unwrap_or_default();
        let masked = crate::daemon::mask_bytes(&raw, p);
        let clip = &masked[..masked.len().min(HEX_CLIP)];
        return format!("hex:{}", hex::encode(clip))
            .chars()
            .take(512)
            .collect();
    }
    crate::daemon::mask_text(&m.payload, p)
        .chars()
        .take(512)
        .collect()
}

/// `http.ws` messages: strings (base64 when `binary`, each after `delay_ms`) or maps
/// `{data, binary, delay_ms}`. A single string is one message.
fn ws_messages(a: &Args<'_>) -> Result<Vec<WsReplayMessage>, CallError> {
    let binary = a.bool("binary")?;
    let delay = a.i64_or("delay_ms", 0)?;
    if !(0..=60_000).contains(&delay) {
        return Err(CallError::usage("delay_ms must be 0 to 60000")
            .with_hint("pass delay_ms in milliseconds (0-60000)"));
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
        ))
        .with_hint("split into multiple http.ws calls or use ws.open"));
    }
    let decode = |i: usize, s: &str| {
        STANDARD.decode(s.trim()).map_err(|_| {
            CallError::usage(format!("messages[{i}] is not valid base64"))
                .with_hint("encode binary payloads as base64, or omit binary: true for text")
        })
    };
    items
        .iter()
        .enumerate()
        .map(|(i, item)| match item {
            Value::Object(m) => {
                let o = Args::new("http.ws", item);
                let bin = o.bool("binary")?;
                let data = m.get("data").and_then(Value::as_str).ok_or_else(|| {
                    CallError::usage(format!("messages[{i}] needs data"))
                        .with_hint("e.g. #{data: \"hello\", binary: false, delay_ms: 0}")
                })?;
                let delay = o.i64_or("delay_ms", 0)?;
                if !(0..=60_000).contains(&delay) {
                    return Err(CallError::usage(format!(
                        "messages[{i}].delay_ms must be 0 to 60000"
                    ))
                    .with_hint("pass delay_ms in milliseconds (0-60000)"));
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
            ))
            .with_hint("pass strings or maps with a data string")),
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
    fn raw_method_stops_at_any_whitespace() {
        assert_eq!(raw_method(b"GET\r\nHost: x\r\n\r\n"), "GET");
        assert_eq!(raw_method(b"  POST /a HTTP/1.1\r\n"), "POST");
        assert_eq!(raw_method(b""), "");
    }

    #[test]
    fn response_head_renders_status_and_headers() {
        let r = ReplayResult {
            status: 302,
            headers: vec![ReplayHeader {
                name: "Location".into(),
                value: "/next".into(),
            }],
            ..ReplayResult::default()
        };
        assert_eq!(
            response_head(&r),
            "HTTP/1.1 302 x\r\nLocation: /next\r\n\r\n"
        );
        let req = "GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
        let (url, next) =
            kage_intruder::redirect(req, &response_head(&r), "https://h:443").expect("a redirect");
        assert_eq!(url, "https://h/next");
        assert!(next.starts_with("GET /next HTTP/1.1\r\n"), "{next}");
    }

    #[test]
    fn single_packet_needs_one_endpoint() {
        let one = vec!["https://a:443".to_owned(), "https://a:443".to_owned()];
        assert_eq!(shared_endpoint(&one).expect("same"), "https://a:443");
        let two = vec!["https://a:443".to_owned(), "https://b:443".to_owned()];
        assert_eq!(
            shared_endpoint(&two).expect_err("differs").message,
            "single_packet requests must share one endpoint (scheme://host:port)"
        );
    }

    #[test]
    fn fingerprint_values_pick_mode_and_profile() {
        let fp = |v: Value| fingerprint_arg(&Args::new("http.send", &v));
        assert_eq!(fp(json!({})).expect("none"), None);
        assert_eq!(fp(json!({"fingerprint": ""})).expect("empty is off"), None);
        assert!(fp(json!({"fingerprint": "chrome"})).is_err());
        let https = Draft {
            url: "https://a/".into(),
            parent: "p1".into(),
            ..Draft::default()
        };
        assert_eq!(
            fingerprint_send(Some("profile:chrome-133-macos"), &https, ReplayMode::Proxy)
                .expect("profile"),
            (ReplayMode::Fingerprint, Some("chrome-133-macos".to_owned()))
        );
        assert_eq!(
            fingerprint_send(Some("source"), &https, ReplayMode::Proxy).expect("source"),
            (ReplayMode::Fingerprint, None)
        );
        let orphan = Draft {
            parent: String::new(),
            ..https.clone()
        };
        assert!(fingerprint_send(Some("source"), &orphan, ReplayMode::Proxy).is_err());
        let plain = Draft {
            url: "http://a/".into(),
            ..https
        };
        assert_eq!(
            fingerprint_send(Some("source"), &plain, ReplayMode::Proxy)
                .expect_err("http")
                .message,
            "fingerprint needs an https target"
        );
    }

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

    #[test]
    fn flatten_req_opts_preserves_from_with_url_or_raw() {
        assert_eq!(
            flatten_req_opts(json!({"req": {"from": "1-a", "url": "https://other.test/x"}})),
            json!({"from": "1-a", "url": "https://other.test/x"})
        );
        assert_eq!(
            flatten_req_opts(
                json!({"req": {"from": "1-a", "raw": "GET / HTTP/1.1\r\nHost: a\r\n\r\n"}})
            ),
            json!({"from": "1-a", "raw": "GET / HTTP/1.1\r\nHost: a\r\n\r\n"})
        );
    }

    #[test]
    fn replace_url_path_preserves_placeholders_and_origin() {
        assert_eq!(
            replace_url_path("https://target.test/old?keep=1", "/api/{{oast}}").expect("ok"),
            "https://target.test/api/{{oast}}?keep=1"
        );
        assert_eq!(
            replace_url_path(
                "https://target.test/old",
                "/users/{{env:id}}?k={{secret:tok}}"
            )
            .expect("ok"),
            "https://target.test/users/{{env:id}}?k={{secret:tok}}"
        );
        assert_eq!(
            replace_url_path("{{env:base}}/old?keep=1", "/new/{{oast}}").expect("ok"),
            "{{env:base}}/new/{{oast}}?keep=1"
        );
        assert_eq!(
            replace_url_path("{{env:staging/base}}", "/v2/{{env:staging/id}}").expect("ok"),
            "{{env:staging/base}}/v2/{{env:staging/id}}"
        );
        assert_eq!(
            replace_url_path("https://{{env:host}}/old?x={{env:q}}", "/new").expect("ok"),
            "https://{{env:host}}/new?x={{env:q}}"
        );
    }

    #[test]
    fn structured_redirect_draft_and_hop_mode_downgrade() {
        let next = "POST /done?x=1 HTTP/1.1\r\nHost: target.test\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\nX-A: 2\r\n\r\nhello";
        let d = structured_redirect_draft(next, "http://target.test/done?x=1".into(), "p1".into());
        assert_eq!(d.method, "POST");
        assert_eq!(d.url, "http://target.test/done?x=1");
        assert!(d.raw.is_none());
        assert!(d.recorded);
        assert!(d.placeholders.is_empty());
        assert_eq!(d.body, b"hello");
        assert_eq!(
            d.headers,
            vec![
                ("Content-Type".into(), "text/plain".into()),
                ("X-A".into(), "1".into()),
                ("X-A".into(), "2".into()),
            ]
        );
        let to_ip = structured_redirect_draft(next, "http://10.0.0.5/done?x=1".into(), "p1".into());
        assert_eq!(to_ip.headers[0], ("Host".into(), "target.test".into()));
        assert_eq!(
            redirect_hop_mode(
                ReplayMode::Fingerprint,
                Some("chrome-133".into()),
                "http://target.test/done"
            ),
            (ReplayMode::Raw, None)
        );
        assert_eq!(
            redirect_hop_mode(
                ReplayMode::Fingerprint,
                Some("chrome-133".into()),
                "https://target.test/done"
            ),
            (ReplayMode::Fingerprint, Some("chrome-133".into()))
        );
        assert_eq!(
            redirect_hop_mode(ReplayMode::Proxy, None, "http://target.test/done"),
            (ReplayMode::Proxy, None)
        );
    }

    #[tokio::test]
    async fn build_draft_strips_content_encoding_preserves_path_ph_and_avoids_secret_double_expand()
    {
        let td = test_support::TestDaemon::new("build-draft");
        td.cx
            .d
            .vault
            .secret_set(
                None,
                "secret",
                "tricky",
                b"pw{{oast}}{{secret:other}}",
                &json!({}),
            )
            .expect("set secret");
        td.cx
            .d
            .vault
            .secret_set(None, "secret", "other", b"LEAKED", &json!({}))
            .expect("set other");

        let ex_id = td
            .cx
            .d
            .traffic
            .record_raw(kage_proxy::RawExchange {
                method: "POST".into(),
                url: "https://target.test/upload".into(),
                request_headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("Content-Encoding".into(), "gzip".into()),
                    ("X-Keep".into(), "yes".into()),
                ],
                request_body: vec![0x1f, 0x8b, 0x08, 0x00],
                status: 200,
                response_body: b"ok".to_vec(),
                ..kage_proxy::RawExchange::default()
            })
            .expect("record");

        // 10_daemon_fns_traffic-10 + 12-12 + 10_daemon_fns_traffic-09:
        let v = json!({
            "from": ex_id,
            "path": "/api/{{oast}}",
            "body": "secret={{secret:tricky}}",
        });
        let d = build_draft(&td.cx, &Args::new("http.send", &v)).expect("draft");
        assert!(
            !d.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")),
            "stale Content-Encoding must be stripped when body is replaced: {:?}",
            d.headers
        );
        assert!(
            d.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-keep")),
            "unrelated headers stay"
        );
        assert_eq!(d.url, "https://target.test/api/{{oast}}");
        assert_eq!(d.body, b"secret=pw{{oast}}{{secret:other}}");
        assert_eq!(
            d.placeholders,
            vec!["{{oast}}".to_owned()],
            "only caller-authored non-vault placeholders are recorded, never vault contents"
        );

        // Explicit set_header Content-Encoding still wins over stripping.
        let v2 = json!({
            "from": ex_id,
            "body": "raw",
            "set_header": ["Content-Encoding: br"],
        });
        let d2 = build_draft(&td.cx, &Args::new("http.send", &v2)).expect("draft2");
        assert!(
            d2.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && v == "br")
        );

        // A vault secret containing {{secret:other}} without any caller {{oast}} produces zero
        // recorded placeholders and is NOT double-expanded in prepare_draft.
        let v3 = json!({
            "from": ex_id,
            "body": "p={{secret:tricky}}",
        });
        let d3 = build_draft(&td.cx, &Args::new("http.send", &v3)).expect("draft3");
        assert!(d3.placeholders.is_empty(), "{:?}", d3.placeholders);
        let (expanded, probes) = prepare_draft(&td.cx, d3).await.expect("prepare");
        assert!(probes.made.is_empty());
        assert_eq!(expanded.body, b"p=pw{{oast}}{{secret:other}}");
    }

    #[tokio::test]
    async fn diff_respects_side_req() {
        let td = test_support::TestDaemon::new("diff-side-req");
        let rec = |body: &[u8]| {
            td.cx
                .d
                .traffic
                .record_raw(kage_proxy::RawExchange {
                    method: "POST".into(),
                    url: "https://target.test/api".into(),
                    request_headers: vec![("Content-Type".into(), "application/json".into())],
                    request_body: body.to_vec(),
                    status: 200,
                    response_headers: vec![("Content-Type".into(), "application/json".into())],
                    response_body: br#"{"ok":true}"#.to_vec(),
                    ..kage_proxy::RawExchange::default()
                })
                .expect("record")
        };
        let a = rec(br#"{"role":"user","id":1}"#);
        let b = rec(br#"{"role":"admin","id":1}"#);

        // Response diff: identical responses -> similarity 1.0, no json changes.
        let resp_diff = td
            .call("diff", json!({"a": a, "b": b}))
            .await
            .expect("resp diff");
        assert_eq!(resp_diff["similarity"], json!(1.0));

        // Request diff: different JSON request bodies -> similarity < 1.0 and changed path!
        let req_diff = td
            .call("diff", json!({"a": a, "b": b, "side": "req"}))
            .await
            .expect("req diff");
        assert!(
            req_diff["similarity"].as_f64().unwrap_or(1.0) < 1.0,
            "expected request diff similarity < 1.0: {req_diff}"
        );
        assert!(
            req_diff.to_string().contains("role"),
            "expected changed JSON field `role` in req diff: {req_diff}"
        );
    }

    #[tokio::test]
    async fn send_draft_validates_persona_and_cancels_pacer_without_spending_budget() {
        let td = test_support::TestDaemon::new("send-budget-order");
        td.call(
            "session.set",
            json!({"key": "budget.requests", "value": "1"}),
        )
        .await
        .expect("set budget cap");

        // 1) Unknown persona fails with not_found BEFORE spending budget.
        let err = send_draft(
            &td.cx,
            Draft {
                method: "GET".into(),
                url: "http://127.0.0.1:9/test".into(),
                ..Draft::default()
            },
            SendOpts {
                persona: Some("missing-persona".into()),
                mode: ReplayMode::Raw,
                http: None,
                hooks: false,
                origin: String::new(),
                timeout: Duration::from_secs(2),
                rps: None,
                after_persona: None,
                raw_verbatim: false,
                refresh: false,
                profile: None,
            },
        )
        .await
        .expect_err("unknown persona");
        assert_eq!(err.code, "not_found");

        // 2) Cancelled pacer wait returns `cancelled` promptly BEFORE spending budget.
        assert_eq!(
            td.cx.d.pacer.reserve("127.0.0.1", 0.05),
            Duration::ZERO,
            "drain burst"
        );
        let ctl = std::sync::Arc::new(crate::jobs::JobCtl::for_test(99));
        let mut job_cx = td.cx.clone();
        job_cx.job = Some(std::sync::Arc::clone(&ctl));
        let send_task = tokio::spawn(async move {
            send_draft(
                &job_cx,
                Draft {
                    method: "GET".into(),
                    url: "http://127.0.0.1:9/test".into(),
                    ..Draft::default()
                },
                SendOpts {
                    persona: None,
                    mode: ReplayMode::Raw,
                    http: None,
                    hooks: false,
                    origin: String::new(),
                    timeout: Duration::from_secs(2),
                    rps: Some(0.05),
                    after_persona: None,
                    raw_verbatim: false,
                    refresh: false,
                    profile: None,
                },
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!send_task.is_finished(), "should be waiting on pacer");
        ctl.cancel.cancel();
        let err = tokio::time::timeout(Duration::from_millis(300), send_task)
            .await
            .expect("cancel must wake promptly")
            .expect("join")
            .expect_err("cancelled");
        assert_eq!(err.code, "cancelled");

        // Budget of 1 is STILL completely unspent!
        spend(&td.cx, 1).expect("budget should still have 1 remaining");
        assert_eq!(spend(&td.cx, 1).expect_err("now exhausted").code, "budget");
    }

    #[tokio::test]
    async fn http_send_redirects_expand_once_follow_placeholder_url_and_binary_post() {
        let td = test_support::TestDaemon::new("send-redirects");
        td.call(
            "environment.set",
            json!({"env": "dev", "name": "base", "value": "http://target.test:8080"}),
        )
        .await
        .expect("env set");
        td.call("environment.use", json!({"env": "dev"}))
            .await
            .expect("env use");
        td.cx
            .d
            .vault
            .secret_set(None, "secret", "tok", b"val{{env:missing}}", &json!({}))
            .expect("secret");

        // 1) Option validation runs BEFORE placeholder expansion: invalid `follow_redirects`
        //    or `fingerprint` fails with usage error before touching `{{env:missing}}` or OAST.
        let err = td
            .call(
                "http.send",
                json!({
                    "url": "{{env:missing}}/start",
                    "fingerprint": "source",
                }),
            )
            .await
            .expect_err("source without from must fail before expansion");
        assert_eq!(err.code, "usage");
        assert!(
            err.message.contains("fingerprint source needs from"),
            "{}",
            err.message
        );

        // 2) `prepare_draft` expands `{{env:base}}/start` and `{{secret:tok}}` ONCE, returning
        //    `recorded: true, placeholders: []` so hop 2 cannot re-expand `{{env:missing}}`.
        let d = Draft {
            method: "GET".into(),
            url: "{{env:base}}/start".into(),
            headers: vec![("X-Tok".into(), "{{secret:tok}}".into())],
            ..Draft::default()
        };
        let (expanded, probes) = prepare_draft(&td.cx, d).await.expect("prepare hop 1");
        assert!(probes.made.is_empty());
        assert_eq!(expanded.url, "http://target.test:8080/start");
        assert!(expanded.recorded && expanded.placeholders.is_empty());
        assert_eq!(
            expanded.headers,
            vec![("X-Tok".to_owned(), "val{{env:missing}}".to_owned())]
        );
        // Computing endpoint + on_site redirect from `expanded.url` works on placeholder URLs.
        let endpoint = url::Url::parse(&expanded.url)
            .map(|u| super::super::redirects::endpoint_of(&u))
            .expect("expanded url parses");
        assert_eq!(endpoint, "http://target.test:8080");
        let (sent, ep) =
            super::super::redirects::raw_request(&expanded).expect("raw_request expanded");
        let resp302 = ReplayResult {
            status: 302,
            headers: vec![ReplayHeader {
                name: "Location".into(),
                value: "/final".into(),
            }],
            ..ReplayResult::default()
        };
        let (next_url, next_raw) =
            kage_intruder::redirect(&sent, &response_head(&resp302), &ep).expect("redirect");
        assert_eq!(next_url, "http://target.test:8080/final");
        let hop2 = structured_redirect_draft(&next_raw, next_url, "p1".into());
        assert!(hop2.raw.is_none() && hop2.recorded && hop2.placeholders.is_empty());
        // Calling `prepare_draft` again on hop 2 would NOT re-expand `{{env:missing}}`.
        let (hop2_again, _) = prepare_draft(&td.cx, hop2).await.expect("no re-expand");
        assert!(
            hop2_again
                .headers
                .iter()
                .any(|(k, v)| k == "X-Tok" && v == "val{{env:missing}}"),
            "{:?}",
            hop2_again.headers
        );

        // 3) Binary POST returning 302 clears body before `raw_request` so redirect succeeds.
        let mut bin_post = Draft {
            method: "POST".into(),
            url: "http://target.test:8080/bin".into(),
            body: vec![0xff, 0xfe, 0x00],
            ..Draft::default()
        };
        assert!(super::super::redirects::raw_request(&bin_post).is_err());
        if matches!(resp302.status, 301..=303)
            && !bin_post.method.eq_ignore_ascii_case("HEAD")
            && bin_post.raw.is_none()
        {
            bin_post.body.clear();
        }
        let (sent_bin, ep_bin) =
            super::super::redirects::raw_request(&bin_post).expect("cleared binary");
        let (next_url, next_raw) =
            kage_intruder::redirect(&sent_bin, &response_head(&resp302), &ep_bin)
                .expect("binary 302 follows");
        assert_eq!(next_url, "http://target.test:8080/final");
        assert!(
            next_raw.starts_with("GET /final HTTP/1.1\r\n"),
            "{next_raw}"
        );

        // 4) `group_text` expands placeholder URL BEFORE `raw_request` and emits CL: 0 on POST.
        let (raw, ep, exp_url, probes) = group_text(
            &td.cx,
            Draft {
                method: "POST".into(),
                url: "{{env:base}}/group".into(),
                ..Draft::default()
            },
        )
        .await
        .expect("group_text");
        assert!(probes.made.is_empty());
        assert_eq!(exp_url, "http://target.test:8080/group");
        assert_eq!(ep, "http://target.test:8080");
        assert!(raw.contains("Content-Length: 0\r\n"), "{raw}");
    }

    #[test]
    fn ws_message_preview_masks_text_and_binary_before_clipping() {
        let secret = "sk_live_ws_secret_99";
        let pairs = vec![(secret.to_owned(), "‹ws…›".to_owned())];

        // Text frame with secret straddling the 512-char boundary is masked before clipping.
        let mut payload = "a".repeat(505);
        payload.push_str(secret);
        payload.push_str("tail");
        let text_msg = kage_proxy::StreamMessage {
            direction: "c2s".into(),
            payload,
            encoding: String::new(),
            ..kage_proxy::StreamMessage::default()
        };
        let preview = ws_message_preview(&text_msg, Some(&pairs));
        assert!(!preview.contains("sk_live"), "{preview}");
        assert!(preview.contains("‹ws…›"), "{preview}");
        assert!(preview.chars().count() <= 512, "len={}", preview.len());

        // Binary (base64) frame: raw bytes are masked BEFORE hex encoding.
        let mut raw = vec![0x01, 0x02];
        raw.extend_from_slice(secret.as_bytes());
        raw.extend_from_slice(&[0xfe, 0xff]);
        let bin_msg = kage_proxy::StreamMessage {
            direction: "c2s".into(),
            payload: STANDARD.encode(&raw),
            encoding: "base64".into(),
            ..kage_proxy::StreamMessage::default()
        };
        let hex_preview = ws_message_preview(&bin_msg, Some(&pairs));
        assert!(hex_preview.starts_with("hex:"), "{hex_preview}");
        assert!(
            !hex_preview.contains(&hex::encode(secret.as_bytes())),
            "secret hex leaked: {hex_preview}"
        );
        assert!(
            hex_preview.contains(&hex::encode("‹ws…›".as_bytes())),
            "mask bytes missing: {hex_preview}"
        );

        // With pairs == None (reveal_always), unmasked hex is returned.
        let revealed = ws_message_preview(&bin_msg, None);
        assert!(
            revealed.contains(&hex::encode(secret.as_bytes())),
            "{revealed}"
        );
    }

    #[tokio::test]
    async fn mask_output_handles_trailing_backslash_vault_secrets_and_reveal_always() {
        let td = test_support::TestDaemon::new("http-mask-output");
        // Secret ending in `\` previously broke `mask_text` over JSON and fell back unmasked.
        td.cx
            .d
            .vault
            .secret_set(None, "password", "bs", br#"pass12\"#, &json!({}))
            .expect("secret");
        // Another vault secret never remembered on `td.cx.s.masked`.
        td.cx
            .d
            .vault
            .secret_set(None, "token", "other", b"sk_live_other_session", &json!({}))
            .expect("other");

        let out = json!({
            "url": "https://t.test/",
            "fp": {"title": r#"hi pass12\ and sk_live_other_session"#},
        });
        let masked = td.cx.d.mask_output(&td.cx.s, out.clone());
        let title = masked["fp"]["title"].as_str().expect("title");
        assert!(!title.contains(r#"pass12\"#), "{title}");
        assert!(!title.contains("sk_live_other_session"), "{title}");
        assert!(title.contains("‹"), "{title}");

        // Under vault.reveal=always, output is returned unmasked.
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());
        let revealed = td.cx.d.mask_output(&td.cx.s, out.clone());
        assert_eq!(revealed, out);
    }

    #[tokio::test]
    async fn http_send_show_returns_masked_fenced_view_and_rejects_non_positive() {
        use std::io::{Read, Write};

        let td = test_support::TestDaemon::new("http-send-show");
        td.cx
            .d
            .vault
            .secret_set(None, "token", "tok", b"sk_live_show_secret", &json!({}))
            .expect("secret");

        let bad = td
            .call(
                "http.send",
                json!({"url": "http://127.0.0.1:1/nope", "show": 0}),
            )
            .await
            .expect_err("zero show rejected");
        assert_eq!(bad.code, "usage", "{bad:?}");

        // Refused before it is sent: nothing listens there, so a send would fail as `runtime`.
        let bad = td
            .call(
                "http.send",
                json!({"url": "http://127.0.0.1:1/nope", "diff": "kage://job/1"}),
            )
            .await
            .expect_err("no exchange to diff against");
        assert_eq!(bad.code, "usage", "{bad:?}");

        let missing = td
            .call("http.send", json!({"from": "zzz"}))
            .await
            .expect_err("missing from");
        assert_eq!(missing.code, "not_found", "{missing:?}");
        assert_eq!(missing.message, "no exchange zzz (hint: kage ls)");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let body = "hello sk_live_show_secret end";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: sid=cookie_secret_99\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).expect("write");
        });

        let sent = td
            .call(
                "http.send",
                json!({
                    "url": format!("http://{addr}/check"),
                    "mode": "raw",
                    "show": 512
                }),
            )
            .await
            .expect("http.send");
        server.join().expect("server");
        let view = sent["view"].as_str().expect("view string");
        assert!(view.contains("hello"), "{view}");
        assert!(!view.contains("sk_live_show_secret"), "{view}");
        assert!(!view.contains("cookie_secret_99"), "{view}");
        assert!(view.contains("‹"), "{view}");
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, AtomicUsize};
    use std::time::Duration;

    use kage_proxy::{CancellationToken, Traffic, TrafficOptions};
    use kage_rpc::paths::DaemonPaths;
    use kage_script::CallError;
    use kage_script::engine::Engine;
    use serde_json::Value;

    use crate::daemon::{Cx, Daemon};
    use crate::events::EventBus;
    use crate::scope::ScopeMgr;
    use crate::sessions::{OpenReq, Sessions};

    pub(crate) struct TestDaemon {
        pub root: PathBuf,
        pub data: PathBuf,
        pub cx: Cx,
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            let _ = self.cx.d.traffic.close();
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl TestDaemon {
        pub(crate) fn new(name: &str) -> Self {
            Self::build(name, false, "")
        }

        /// With a per-user settings directory, [`Self::settings`].
        pub(crate) fn with_settings(name: &str) -> Self {
            Self::build(name, true, "")
        }

        /// [`Self::with_settings`], started on this `kage.toml`.
        pub(crate) fn with_kage_toml(name: &str, text: &str) -> Self {
            Self::build(name, true, text)
        }

        pub(crate) fn settings(&self) -> PathBuf {
            self.root.join("settings")
        }

        fn build(name: &str, settings: bool, kage_toml: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "kage-fn-{}-{name}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            let _ = std::fs::remove_dir_all(&root);
            let data = root.join("kage-data");
            let paths = DaemonPaths::new(&data);
            paths.ensure_dirs().expect("dirs");
            if !kage_toml.is_empty() {
                std::fs::write(data.join("kage.toml"), kage_toml).expect("kage.toml");
            }
            let config = Arc::new(crate::config::ConfigFile::load(
                data.join("kage.toml"),
                settings.then(|| root.join("settings/config.toml")),
            ));
            let traffic =
                Traffic::open(&data, TrafficOptions::new("127.0.0.1:0")).expect("traffic");
            let scope = ScopeMgr::load(data.join("scope.toml"), Arc::clone(&traffic));
            let events = EventBus::new(Arc::clone(&traffic));
            let sessions =
                Sessions::load(paths.dir.join("sessions.json"), Duration::from_secs(3600));
            let registry = Arc::new(crate::fns::build());
            registry.guard(crate::fns::call_guard());
            registry.on_error(Arc::new(|cx: &Cx, e| cx.d.mask_error(&cx.s, e)));
            let vault = Arc::new(kage_vault::Vault::open(&data.join("_vault")).expect("vault"));
            let state = Arc::new(
                crate::state::StateDb::open(&paths.dir.join("state.sqlite")).expect("state"),
            );
            let oast =
                crate::oast::Oast::new(Arc::clone(&state), Arc::clone(&config), Arc::clone(&vault));
            let (passive, _) = crate::fns::issues::Passive::load(&data, &config.get().scan);
            let engine = Engine::new(registry, tokio::runtime::Handle::current());
            let d = Arc::new(Daemon {
                traffic,
                paths,
                managed: true,
                started_at: crate::util::now(),
                sessions,
                events,
                scope,
                engine,
                last_traffic: AtomicI64::new(crate::util::now()),
                execs: AtomicUsize::new(0),
                shutdown: CancellationToken::new(),
                idle_exit: Duration::ZERO,
                out_seq: AtomicI64::new(0),
                protocol: kage_rpc::PROTOCOL,
                vault,
                state,
                config,
                oast,
                icpt: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                rewrite_errors: Arc::default(),
                rewrite_reload: std::sync::Mutex::new(()),
                taps: crate::fns::tap::Taps::default(),
                ws_owned: std::sync::Mutex::default(),
                jobs: crate::jobs::Jobs::default(),
                pacer: crate::pacer::Pacer::default(),
                pools: crate::pools::Pools::default(),
                passive,
                browser: tokio::sync::OnceCell::new(),
                browsers: std::sync::Mutex::new(std::collections::HashMap::new()),
                browser_start: tokio::sync::Mutex::new(()),
                recordings: crate::fns::browser_login::recordings(),
                control: std::sync::Mutex::new(None),
                idem_inflight: std::sync::Mutex::default(),
                pkcs11_modules: Vec::new(),
                cli_upstream: None,
                listeners: tokio::sync::Mutex::new(Vec::new()),
                next_listener: std::sync::atomic::AtomicU64::new(1),
                net_lock: std::sync::Mutex::new(()),
                scan_lock: std::sync::Mutex::new(()),
                backup_lock: std::sync::Mutex::new(()),
                captcha_inflight: std::sync::Mutex::default(),
                masks: std::sync::Mutex::new((
                    u64::MAX,
                    std::time::Instant::now(),
                    Arc::new(Vec::new()),
                )),
            });
            d.pools.sync(&d.config.get().pools);
            let (s, _) = d
                .sessions
                .open(OpenReq {
                    name: "test".into(),
                    ..OpenReq::default()
                })
                .expect("open session");
            let cx = Cx {
                d,
                s,
                exec: false,
                persona: None,
                job: None,
                rps: None,
                scan_threshold: None,
                sent: None,
                browser: None,
            };
            Self { root, data, cx }
        }

        pub(crate) async fn call(&self, func: &str, args: Value) -> Result<Value, CallError> {
            let (desc, f) = self.cx.d.registry().handler(func)?;
            desc.check_args(&args)?;
            f(self.cx.clone(), args).await
        }
    }
}

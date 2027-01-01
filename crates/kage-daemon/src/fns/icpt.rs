//! `icpt.*`: the intercept queue, configured per session ("owner"); the union of every
//! owner's sources is what the proxy holds. By default a session holds only its own agent
//! tag and only in-scope URLs. An owner narrows further by host, method, URL regex and a Rhai
//! filter, and may hold responses and WebSocket messages too.

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use base64::Engine as _;
use kage_hook::Filter;
use kage_proxy::{
    Hold, HoldCtx, InterceptConfig, InterceptEdit, InterceptItem, InterceptPhase, PhaseRules,
};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind, fence, redact_head, wrap};
use regex::Regex;
use serde_json::{Value, json};

use crate::daemon::{Cx, Daemon};

/// One session's intercept settings.
#[derive(Debug, Clone, Default)]
pub(crate) struct Owner {
    pub sources: BTreeSet<String>,
    pub requests: bool,
    pub responses: bool,
    pub websocket: bool,
    /// Seconds until a held item is forwarded unchanged; `0` waits forever.
    pub timeout_secs: u64,
    /// The matchers for requests, and for the other phases without their own.
    pub rules: PhaseRules,
    /// The matchers for responses; `None`: `rules`.
    pub response_rules: Option<PhaseRules>,
    /// The matchers for WebSocket messages; `None`: `rules`.
    pub ws_rules: Option<PhaseRules>,
}

impl Owner {
    fn wants_phase(&self, p: InterceptPhase) -> bool {
        match p {
            InterceptPhase::Request => self.requests,
            InterceptPhase::Response => self.responses,
            InterceptPhase::Ws => self.websocket,
        }
    }

    /// The matchers items of phase `p` are held by.
    fn rules_for(&self, p: InterceptPhase) -> &PhaseRules {
        match p {
            InterceptPhase::Request => &self.rules,
            InterceptPhase::Response => self.response_rules.as_ref().unwrap_or(&self.rules),
            InterceptPhase::Ws => self.ws_rules.as_ref().unwrap_or(&self.rules),
        }
    }

    /// Whether this owner holds the item (its source and scope already checked).
    fn matches(&self, ctx: &HoldCtx<'_>, url: &str) -> bool {
        self.wants_phase(ctx.phase) && self.rules_for(ctx.phase).matches(ctx, url)
    }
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
        ))
        .with_hint("pass timeout >= 0 (0 waits until released)"));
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
            for (id, o) in candidates.into_iter().filter(|(_, o)| {
                (o.rules_for(ctx.phase).scope_all || inside) && o.matches(ctx, &url)
            }) {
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

fn item_row(i: &InterceptItem, note: &kage_proxy::Annotation) -> Value {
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
    if !i.encoding.is_empty() {
        v["encoding"] = json!(i.encoding);
    }
    annotate_json(&mut v, note);
    v
}

/// Adds `hl` and `note` when set.
fn annotate_json(v: &mut Value, note: &kage_proxy::Annotation) {
    if !note.hl.is_empty() {
        v["hl"] = json!(note.hl);
    }
    if !note.note.is_empty() {
        v["note"] = json!(note.note);
    }
}

/// `icpt.annotate`'s error for a failed [`kage_proxy::Intercept::annotate`].
fn annotate_error(e: kage_proxy::AnnotateError, id: u64) -> CallError {
    match e {
        kage_proxy::AnnotateError::NotHeld => CallError::not_found(format!(
            "no held item {id} (forwarded, dropped or timed out)"
        ))
        .with_hint("kage icpt ls lists held items"),
        kage_proxy::AnnotateError::WebSocket => CallError::usage(
            "a held WebSocket message has no exchange of its own: annotate its connection (history.annotate)",
        )
        .with_hint("annotate its connection with: kage history annotate ID --hl COLOR --note TEXT"),
    }
}

/// The `headers` edit of `icpt.fwd`: `[name, value]` pairs or `"Name: value"` lines (one string
/// is one line); `[]` forwards none. A malformed element is refused: dropping it would replace
/// every header.
fn fwd_headers(v: Option<&Value>) -> Result<Option<Vec<(String, String)>>, CallError> {
    let one = |h: &Value| {
        super::http::header_pair(h).ok_or_else(|| {
            CallError::usage(format!(
                "headers: {h} is not [name, value] or \"Name: value\""
            ))
            .with_hint("pass [[\"Name\", \"value\"]] or [\"Name: value\"]")
        })
    };
    match v {
        None => Ok(None),
        Some(Value::Array(hs)) => hs.iter().map(one).collect::<Result<_, _>>().map(Some),
        Some(line @ Value::String(_)) => one(line).map(|h| Some(vec![h])),
        Some(other) => Err(
            CallError::usage(format!("headers must be an array, got {other}"))
                .with_hint("pass an array of [name, value] pairs or \"Name: value\" lines"),
        ),
    }
}

/// The placeholders an `icpt.fwd` edit may fill in: those in `edited` that no `held` text
/// (the held message as its sender wrote it) holds already.
fn edit_placeholders(held: &[&str], edited: &[&str]) -> Vec<String> {
    let theirs: BTreeSet<&str> = held
        .iter()
        .flat_map(|t| kage_vault::template::placeholders(t))
        .collect();
    let mut mine: Vec<String> = Vec::new();
    for p in edited
        .iter()
        .flat_map(|t| kage_vault::template::placeholders(t))
    {
        if !theirs.contains(p) && !mine.iter().any(|m| m == p) {
            mine.push(p.to_owned());
        }
    }
    mine
}

/// The `status` edit of `icpt.fwd`: any three-digit code (odd codes are deliberate edits).
fn fwd_status(a: &Args<'_>) -> Result<Option<u16>, CallError> {
    a.i64("status")?
        .map(|s| {
            u16::try_from(s)
                .ok()
                .filter(|c| (100..=999).contains(c))
                .ok_or_else(|| {
                    CallError::usage(format!("status must be 100 to 999, got {s}"))
                        .with_hint("pass an integer HTTP status from 100 to 999")
                })
        })
        .transpose()
}

fn find(cx: &Cx, a: &Args<'_>) -> Result<std::sync::Arc<InterceptItem>, CallError> {
    let raw = a.req_str("id")?;
    let id: u64 = Handle::id_of(&raw, Kind::Intercept)
        .map_err(|e| {
            CallError::usage(e.to_string())
                .with_hint("pass a numeric id or kage://ic/ID from kage icpt ls")
        })?
        .id
        .parse()
        .map_err(|_| {
            CallError::usage("intercept id must be a number")
                .with_hint("pass a numeric id or kage://ic/ID from kage icpt ls")
        })?;
    cx.d.traffic
        .intercept()
        .items()
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| {
            CallError::not_found(format!(
                "no held item {id} (forwarded, dropped or timed out)"
            ))
            .with_hint("kage icpt ls lists held items")
        })
}

/// The matchers of one phase from `icpt.on` arguments (the flat keys, or a
/// `response_rules`/`ws_rules` map).
fn phase_rules(a: &Args<'_>) -> Result<PhaseRules, CallError> {
    let scope = a.str_or("scope", "in");
    if scope != "in" && scope != "all" {
        return Err(
            CallError::usage(format!("scope must be in or all, got {scope:?}"))
                .with_hint("pass scope: \"in\" or \"all\""),
        );
    }
    let url_regex = a
        .str("url_regex")
        .map(|r| {
            Regex::new(&r).map_err(|e| {
                CallError::usage(format!("url_regex: {e}"))
                    .with_hint("fix the regular expression syntax")
            })
        })
        .transpose()?;
    let ws_from_client = match a.str_or("ws_dir", "").as_str() {
        "" => None,
        "c2s" => Some(true),
        "s2c" => Some(false),
        _ => {
            return Err(CallError::usage("ws_dir must be c2s or s2c")
                .with_hint("pass ws_dir: \"c2s\" or \"s2c\""));
        }
    };
    let filter = a
        .str("filter")
        .map(|src| Filter::compile(&src).map_err(|e| CallError::usage(format!("filter: {e}")).with_hint("a Rhai expression over `f`, e.g. f.method == \"POST\" && f.path.starts_with(\"/api/\")")))
        .transpose()?;
    Ok(PhaseRules {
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
        ws_from_client,
    })
}

/// The `key` map of `v` (`response_rules` or `ws_rules`) as matchers; `None` when absent.
fn rules_arg(v: &Value, key: &str) -> Result<Option<PhaseRules>, CallError> {
    let parsed;
    let obj = match v.get(key) {
        None | Some(Value::Null) => return Ok(None),
        // A map written as JSON text (CLI, MCP clients that stringify).
        Some(Value::String(s)) => {
            parsed = serde_json::from_str::<Value>(s)
                .ok()
                .filter(Value::is_object)
                .ok_or_else(|| {
                    CallError::usage(format!("{key} must be an object")).with_hint(
                        "pass a map with keys: scope, host, skip_host, methods, url_regex, filter, ws_dir",
                    )
                })?;
            &parsed
        }
        Some(o @ Value::Object(_)) => o,
        Some(_) => {
            return Err(CallError::usage(format!("{key} must be an object")).with_hint(
                "pass a map with keys: scope, host, skip_host, methods, url_regex, filter, ws_dir",
            ));
        }
    };
    if let Some(map) = obj.as_object()
        && let Some(bad) = map.keys().find(|k| !PHASE_RULE_KEYS.contains(&k.as_str()))
    {
        return Err(CallError::usage(format!(
            "{key}.{bad} is not a matcher; use {}",
            PHASE_RULE_KEYS.join(", ")
        ))
        .with_hint(format!("allowed keys: {}", PHASE_RULE_KEYS.join(", "))));
    }
    phase_rules(&Args::new("icpt.on", obj)).map(Some)
}

/// The keys of a `response_rules` / `ws_rules` object.
const PHASE_RULE_KEYS: [&str; 7] = [
    "scope",
    "host",
    "skip_host",
    "methods",
    "url_regex",
    "filter",
    "ws_dir",
];

/// An owner from `icpt.on` arguments `v` (`a` over the same map).
fn owner_of(cx: &Cx, a: &Args<'_>, v: &Value) -> Result<Owner, CallError> {
    owner_from(&cx.s.tag, a, v)
}

/// [`owner_of`] for a session tagged `tag`.
fn owner_from(tag: &str, a: &Args<'_>, v: &Value) -> Result<Owner, CallError> {
    let mut sources: BTreeSet<String> = a.strings("sources").into_iter().collect();
    if sources.is_empty() && a.get("sources").is_none() {
        sources.insert(tag.to_owned());
    }
    let phases = a.strings("phases");
    let (requests, responses, websocket) = if phases.is_empty() {
        (true, a.bool("responses")?, a.bool("websocket")?)
    } else {
        for p in &phases {
            if !matches!(p.as_str(), "request" | "response" | "ws") {
                return Err(CallError::usage(format!(
                    "phases: request, response or ws, got {p:?}"
                ))
                .with_hint("pass any of \"request\", \"response\", \"ws\""));
            }
        }
        let has = |p: &str| phases.iter().any(|x| x == p);
        (has("request"), has("response"), has("ws"))
    };
    Ok(Owner {
        sources,
        requests,
        responses,
        websocket,
        timeout_secs: timeout_of(a)?,
        rules: phase_rules(a)?,
        response_rules: rules_arg(v, "response_rules")?,
        ws_rules: rules_arg(v, "ws_rules")?,
    })
}

/// The matchers as `icpt.on` takes them.
fn rules_json(r: &PhaseRules) -> Value {
    json!({
        "scope": if r.scope_all { "all" } else { "in" },
        "host": r.hosts,
        "skip_host": r.skip_hosts,
        "methods": r.methods,
        "url_regex": r.url_regex.as_ref().map(Regex::as_str),
        "filter": r.filter.as_ref().map(Filter::source),
        "ws_dir": match r.ws_from_client {
            Some(true) => "c2s",
            Some(false) => "s2c",
            None => "",
        },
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
    let mut out = rules_json(&o.rules);
    out["sources"] = json!(o.sources);
    out["phases"] = json!(phases);
    out["timeout"] = json!(o.timeout_secs);
    out["response_rules"] = o.response_rules.as_ref().map_or(Value::Null, rules_json);
    out["ws_rules"] = o.ws_rules.as_ref().map_or(Value::Null, rules_json);
    out
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("icpt.on", Effect::Mutates)
            .idempotent()
            .doc("Holds this session's traffic (its agent tag, in-scope unless scope=\"all\") for review. Add tags via sources (\"\" = untagged, trailing * = prefix); narrow with host, skip_host, methods, url_regex, ws_dir, or a Rhai filter over `f`. Holds requests by default; add responses=true, websocket=true, or phases. Held items emit `held` events and auto-forward unchanged after timeout seconds (0 = never). Returns the active owner settings.")
            .example("icpt.on(#{methods: [\"POST\"], filter: \"f.path.starts_with(\\\"/api/\\\")\", websocket: true})")
            .returns("map")
            .opts(&[
                ("sources", "array", "tags to hold (default: this session's tag); \"\" = untagged, trailing * = prefix"),
                ("responses", "bool", "hold responses too (default false)"),
                ("websocket", "bool", "hold WebSocket messages too (default false)"),
                ("phases", "array", "instead of flags: any of request, response, ws"),
                ("host", "array", "only these hosts (exact or *.suffix)"),
                ("skip_host", "array", "never these hosts (exact or *.suffix); wins over host"),
                ("methods", "array", "only these methods"),
                ("url_regex", "string", "only URLs matching this regex"),
                ("filter", "string", "only flows this Rhai expression (or fn filter(f)) returns true for"),
                ("timeout", "int", "seconds until forwarded unchanged (default 120; 0 = forever)"),
                ("scope", "string", "in (default) or all"),
                ("ws_dir", "string", "WebSocket messages: c2s or s2c (default both)"),
                ("response_rules", "map", "matchers for held responses (scope, host, skip_host, methods, url_regex, filter); absent: same as requests"),
                ("ws_rules", "map", "matchers for held WebSocket messages (scope, host, skip_host, methods, url_regex, filter, ws_dir); absent: same as requests"),
            ])
            .enum_values("scope", &["in", "all"])
            .enum_values("ws_dir", &["c2s", "s2c"]),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.on", &v);
            let owner = owner_of(&cx, &a, &v)?;
            let out = owner_json(&owner);
            cx.d.icpt.lock().unwrap_or_else(|e| e.into_inner()).insert(cx.s.id.clone(), owner);
            apply(&cx.d);
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("icpt.off", Effect::Mutates)
            .idempotent()
            .doc("Stops holding traffic for this session and forwards its held items unchanged (items also held by other sessions stay held). Returns {on, held}.")
            .example(r#"icpt.off()"#)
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
            .doc("Lists held requests, responses, and WebSocket messages oldest first, plus this session's intercept settings. Returns {items, meta: {total, settings}}.")
            .example(r#"icpt.ls().items"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            let ic = cx.d.traffic.intercept();
            let items: Vec<Value> = ic.items().iter().map(|i| item_row(i, &ic.note(i.id))).collect();
            let mine = cx.d.icpt.lock().unwrap_or_else(|e| e.into_inner()).get(&cx.s.id).map(owner_json);
            Ok(json!({"items": items, "meta": {"total": items.len(), "settings": mine}}))
        },
    );
    r.register(
        FnDesc::new("icpt.show", Effect::Reads)
            .doc("Shows a held item as fenced raw HTTP (body truncated to 8192 chars) or a WebSocket message. Credential headers are redacted unless reveal=true (audited); vault values are masked unless vault.reveal=always. Returns {text}.")
            .example(r#"icpt.show("3")"#)
            .arg("id", "string", "item id or kage://ic/ handle")
            .returns("map")
            .opts(&[("reveal", "bool", "show credential headers unredacted (audited, default false)")])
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
            let reveal = a.bool("reveal")?;
            if !reveal {
                head = redact_head(&head);
            } else if !cx.exec {
                let (cx3, obj) = (cx.clone(), Handle::new(Kind::Intercept, i.id.to_string()).to_string());
                tokio::task::spawn_blocking(move || super::vault::audit_reveal(&cx3, &obj))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?;
            }
            let pairs = (!cx.s.reveal_always())
                .then(|| cx.d.mask_pairs(&cx.s))
                .filter(|p| !p.is_empty());
            if let Some(p) = &pairs {
                head = crate::daemon::mask_text_with_url(&head, p);
            }
            let body: String = if i.body_base64 {
                format!("[base64 body, {} chars]", i.body.len())
            } else if let Some(p) = &pairs {
                crate::daemon::mask_text(&i.body, p).chars().take(8192).collect()
            } else {
                i.body.chars().take(8192).collect()
            };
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
            .doc("Returns a held item as structured fields for editing: {id, h, phase, tag, method, url, status, headers, body, body_base64} (plus dir, binary for WebSocket; encoding, hl, note if set). Credential headers are redacted unless reveal=true (audited); vault values are masked unless vault.reveal=always.")
            .example(r#"icpt.get("3").body"#)
            .arg("id", "string", "item id or kage://ic/ handle")
            .returns("map")
            .opts(&[("reveal", "bool", "credential headers unredacted (audited, default false)")])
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
            let reveal = a.bool("reveal")?;
            if !reveal {
                head = redact_head(&head);
            } else if !cx.exec {
                let (cx3, obj) = (cx.clone(), h.clone());
                tokio::task::spawn_blocking(move || super::vault::audit_reveal(&cx3, &obj))
                    .await
                    .map_err(|e| CallError::runtime(e.to_string()))?;
            }
            let pairs = (!cx.s.reveal_always())
                .then(|| cx.d.mask_pairs(&cx.s))
                .filter(|p| !p.is_empty());
            let (url, body) = if let Some(p) = &pairs {
                head = crate::daemon::mask_text_with_url(&head, p);
                let url = crate::daemon::mask_text_with_url(&i.url, p);
                let body = if i.body_base64 {
                    match base64::engine::general_purpose::STANDARD.decode(i.body.trim()) {
                        Ok(raw) => base64::engine::general_purpose::STANDARD
                            .encode(crate::daemon::mask_bytes(&raw, p)),
                        Err(_) => crate::daemon::mask_text(&i.body, p),
                    }
                } else {
                    crate::daemon::mask_text(&i.body, p)
                };
                (url, body)
            } else {
                (i.url.clone(), i.body.clone())
            };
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
                "url": url,
                "status": i.status,
                "headers": headers,
                "body": body,
                "body_base64": i.body_base64,
            });
            if i.phase == InterceptPhase::Ws {
                out["dir"] = json!(i.direction);
                out["binary"] = json!(i.binary);
            }
            if !i.encoding.is_empty() {
                out["encoding"] = json!(i.encoding);
            }
            annotate_json(&mut out, &cx.d.traffic.intercept().note(i.id));
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("icpt.fwd", Effect::Sends)
            .takes_secrets()
            .doc("Forwards a held item with optional edits (method, url, status 100-999, headers replacing all, body/body_base64). WebSocket items accept body/body_base64 only. Placeholders added by the edit expand. Returns {forwarded, edited, intercept_response} (plus oast if probes were created).")
            .example(r#"icpt.fwd("3", #{body: "{\"role\":\"user\"}", intercept_response: true})"#)
            .arg("id", "string", "item id or handle")
            .returns("map")
            .opts(&[
                ("method", "string", "new request method"),
                ("url", "string", "new request URL"),
                ("status", "int", "new response status (100-999)"),
                ("headers", "array", "[[name, value]] or \"Name: value\" lines (replaces all; [] sends none)"),
                ("body", "string", "new body text (or base64 if body_base64=true)"),
                ("body_base64", "bool", "body is standard base64 (default false)"),
                ("intercept_response", "bool", "held request only: hold its response for this session (default false)"),
                ("keep_length", "bool", "keep typed Content-Length instead of recalculating (default false)"),
                ("reencode", "bool", "recompress edited body with original Content-Encoding (default false)"),
            ]),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.fwd", &v);
            let i = find(&cx, &a)?;
            let hold_response = if a.bool("intercept_response")? {
                if i.phase != InterceptPhase::Request {
                    return Err(
                        CallError::usage("intercept_response applies to held requests only")
                            .with_hint("omit intercept_response for responses and WebSocket messages"),
                    );
                }
                let timeout_secs = cx
                    .d
                    .icpt
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&cx.s.id)
                    .map(|o| o.timeout_secs)
                    .ok_or_else(|| {
                        CallError::usage("intercept is off for this session; icpt.on first")
                            .with_hint("enable intercept first: kage icpt on")
                    })?;
                Some(Hold {
                    timeout_secs,
                    owners: BTreeSet::from([cx.s.id.clone()]),
                })
            } else {
                None
            };
            if i.phase == InterceptPhase::Ws && ["method", "url", "status", "headers"].iter().any(|k| a.get(k).is_some()) {
                return Err(
                    CallError::usage("a WebSocket message takes a body edit only")
                        .with_hint("pass body (and body_base64 for binary) only"),
                );
            }
            let (keep_length, reencode) = (a.bool("keep_length")?, a.bool("reencode")?);
            if i.phase == InterceptPhase::Ws && (keep_length || reencode) {
                return Err(
                    CallError::usage("keep_length and reencode apply to HTTP messages")
                        .with_hint("omit keep_length and reencode for WebSocket messages"),
                );
            }
            let edited = ["method", "url", "status", "headers", "body"].iter().any(|k| a.get(k).is_some());
            let mut made = Vec::new();
            let edit = if edited {
                let method = a.str("method");
                let status = fwd_status(&a)?;
                let body_base64 = a.bool("body_base64")?;
                let raw_headers = fwd_headers(a.get("headers"))?;
                let raw_body = a.text("body");
                if body_base64 && let Some(b) = &raw_body {
                    base64::engine::general_purpose::STANDARD
                        .decode(b.trim())
                        .map_err(|_| {
                            CallError::usage("body is not valid base64")
                                .with_hint("encode body as standard base64 or pass body_base64: false")
                        })?;
                }
                let raw_url = a.str("url");
                let mut texts: Vec<&str> = raw_url.iter().map(String::as_str).collect();
                if !body_base64 {
                    texts.extend(raw_body.as_deref());
                }
                if let Some(hs) = &raw_headers {
                    texts.extend(hs.iter().map(|(_, v)| v.as_str()));
                }
                // A client sends the whole message back with its edit: what the held message
                // already says is its sender's text, never filled in (a target's
                // `{{secret:…}}` must not get the vault value, nor its `{{oast}}` probes).
                let mut held: Vec<&str> = vec![&i.url];
                if !i.body_base64 {
                    held.push(&i.body);
                }
                held.extend(i.headers.iter().map(|(_, v)| v.as_str()));
                let mine = edit_placeholders(&held, &texts);
                let mine_refs: Vec<&str> = mine.iter().map(String::as_str).collect();
                let probes = super::expand::oast_probes(&cx, &mine_refs).await?;
                made = probes.made.clone();
                // Offload sync vault/SQLite placeholder expansion off Tokio workers.
                let cx2 = cx.clone();
                type ExpandedEdit = (
                    Option<Vec<(String, String)>>,
                    Option<String>,
                    Option<String>,
                );
                let (headers, body, url) = tokio::task::spawn_blocking(
                    move || -> Result<ExpandedEdit, CallError> {
                        let ex = |t: &str| -> Result<String, CallError> {
                            let e = super::expand::expand_kinds(
                                &cx2,
                                t,
                                &probes,
                                super::expand::Kinds::Only(&mine),
                            )?;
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
                Some(InterceptEdit {
                    method,
                    url,
                    status,
                    headers,
                    body,
                    body_base64,
                    keep_length,
                    reencode,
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
            let mut out = json!({"forwarded": i.id, "edited": edited, "intercept_response": intercept_response});
            if !made.is_empty() {
                out["oast"] = super::expand::Probes { made }.handles();
            }
            Ok(out)
        },
    );
    r.register(
        FnDesc::new("icpt.annotate", Effect::Mutates)
            .idempotent()
            .doc("Sets highlight and/or note on a held request or response (recorded to history as hl and note; \"\" clears). WebSocket messages cannot be annotated here. Returns {id, hl, note}.")
            .arg("id", "string", "item id or handle")
            .returns("map")
            .example("icpt.annotate(\"3\", #{hl: \"red\", note: \"token in body\"})")
            .opts(&[
                ("hl", "string", "red, orange, yellow, green, cyan, blue, purple, pink, gray, or \"\" to clear"),
                ("note", "string", "up to 4096 characters, or \"\" to clear"),
            ])
            .enum_values("hl", super::history::HIGHLIGHTS),
        |cx: Cx, v| async move {
            let a = Args::new("icpt.annotate", &v);
            let (hl, note) = super::history::annotation_fields(&a)?;
            let i = find(&cx, &a)?;
            let set = cx
                .d
                .traffic
                .intercept()
                .annotate(i.id, hl, note)
                .map_err(|e| annotate_error(e, i.id))?;
            Ok(json!({"id": i.id, "hl": set.hl, "note": set.note}))
        },
    );
    r.register(
        FnDesc::new("icpt.fwd_all", Effect::Sends)
            .idempotent()
            .doc("Forwards every held item across all sessions unchanged, oldest first. Returns {forwarded}.")
            .example(r#"icpt.fwd_all()"#)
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
            .doc("Drops a held item (requests return empty 502; WebSocket messages are suppressed); history keeps it marked dropped. Returns {dropped}.")
            .example(r#"icpt.drop("3")"#)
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
            .doc("Drops every held item across all sessions (requests return empty 502; WebSocket messages are suppressed). Returns {dropped}.")
            .example(r#"icpt.drop_all()"#)
            .returns("map"),
        |cx: Cx, _v| async move { Ok(json!({"dropped": cx.d.traffic.intercept().drop_all()})) },
    );
    r.register(
        FnDesc::new("icpt.sources", Effect::Reads)
            .doc("Lists traffic source tags seen in the last 10 minutes or configured, with held counts. Returns {items}.")
            .example(r#"icpt.sources().items"#)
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
    use std::time::Duration;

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

    fn owner(v: &Value) -> Result<Owner, CallError> {
        owner_from("agent", &Args::new("icpt.on", v), v)
    }

    #[test]
    fn response_rules_replace_the_flat_matchers_for_responses() {
        let o = owner(&json!({
            "host": ["a.test"],
            "methods": ["post"],
            "responses": true,
            "response_rules": {"host": ["B.test"], "scope": "all"},
        }))
        .expect("owner");
        assert_eq!(o.rules_for(InterceptPhase::Request).hosts, ["a.test"]);
        assert_eq!(o.rules_for(InterceptPhase::Request).methods, ["POST"]);
        let resp = o.rules_for(InterceptPhase::Response);
        assert_eq!(resp.hosts, ["b.test"]);
        assert!(resp.methods.is_empty() && resp.scope_all);
        assert!(
            !o.rules_for(InterceptPhase::Request).scope_all,
            "the request scope stays in"
        );
        assert_eq!(
            o.rules_for(InterceptPhase::Ws).hosts,
            ["a.test"],
            "no ws_rules: the flat matchers"
        );
    }

    #[test]
    fn without_phase_rules_every_phase_uses_the_flat_matchers() {
        let o = owner(&json!({"host": "a.test", "response_rules": null})).expect("owner");
        assert!(o.response_rules.is_none() && o.ws_rules.is_none());
        assert_eq!(o.rules_for(InterceptPhase::Response).hosts, ["a.test"]);
        assert_eq!(o.rules_for(InterceptPhase::Ws).hosts, ["a.test"]);
    }

    #[test]
    fn owner_json_echoes_phase_rules() {
        let o = owner(&json!({
            "host": ["a.test"],
            "response_rules": {"host": ["b.test"], "url_regex": "^https://"},
        }))
        .expect("owner");
        let j = owner_json(&o);
        assert_eq!(j["host"], json!(["a.test"]));
        assert_eq!(j["scope"], "in");
        assert_eq!(j["response_rules"]["host"], json!(["b.test"]));
        assert_eq!(j["response_rules"]["url_regex"], "^https://");
        assert_eq!(j["response_rules"]["scope"], "in");
        assert_eq!(j["ws_rules"], Value::Null);
        assert_eq!(j["sources"], json!(["agent"]));
    }

    #[test]
    fn fwd_headers_take_pairs_and_lines_and_refuse_the_rest() {
        let pairs = |v: Value| fwd_headers(Some(&v));
        let owned = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        assert_eq!(
            pairs(json!([["Host", "a.test"], "X-Test: 1", ["X-N", 1]])).expect("valid"),
            Some(vec![
                owned("Host", "a.test"),
                owned("X-Test", "1"),
                owned("X-N", "1")
            ])
        );
        assert_eq!(
            pairs(json!("X-A: b, c")).expect("one line"),
            Some(vec![owned("X-A", "b, c")])
        );
        assert_eq!(pairs(json!([])).expect("none"), Some(vec![]));
        assert_eq!(fwd_headers(None).expect("absent"), None);
        assert_eq!(
            pairs(json!(["no colon"])).expect_err("no colon").code,
            "usage"
        );
        assert_eq!(
            pairs(json!([["A"]])).expect_err("one element").code,
            "usage"
        );
    }

    #[test]
    fn fwd_fills_only_placeholders_the_edit_added() {
        let held = ["https://t/", "{\"k\":\"{{secret:api_key}}\"} {{oast}}", "a"];
        let edited = [
            "https://t/",
            "{\"k\":\"{{secret:api_key}}\"} {{oast}}",
            "{{oast:mine}}",
            "{{acct:alice.password}}",
        ];
        assert_eq!(
            edit_placeholders(&held, &edited),
            ["{{oast:mine}}", "{{acct:alice.password}}"]
        );
    }

    #[test]
    fn fwd_status_refuses_out_of_range_codes() {
        let status = |v: Value| fwd_status(&Args::new("icpt.fwd", &v));
        assert_eq!(status(json!({"status": 404})).expect("valid"), Some(404));
        assert_eq!(status(json!({"status": "999"})).expect("valid"), Some(999));
        assert_eq!(status(json!({})).expect("absent"), None);
        assert_eq!(
            status(json!({"status": -1})).expect_err("negative").message,
            "status must be 100 to 999, got -1"
        );
        assert!(status(json!({"status": 70000})).is_err());
        assert!(status(json!({"status": 99})).is_err());
    }

    #[test]
    fn annotate_needs_a_field_and_refuses_websocket_items() {
        let fields =
            |v: Value| super::super::history::annotation_fields(&Args::new("icpt.annotate", &v));
        assert_eq!(
            fields(json!({"id": "1"})).expect_err("no field").message,
            "pass hl or note"
        );
        assert!(fields(json!({"hl": "magenta"})).is_err());
        assert_eq!(
            fields(json!({"hl": "", "note": "x"})).expect("valid"),
            (Some(String::new()), Some("x".to_owned()))
        );
        let ws = annotate_error(kage_proxy::AnnotateError::WebSocket, 3);
        assert_eq!(ws.code, "usage");
        assert!(ws.message.contains("history.annotate"), "{}", ws.message);
        assert_eq!(
            annotate_error(kage_proxy::AnnotateError::NotHeld, 3).code,
            "not_found"
        );
    }

    #[test]
    fn ws_dir_holds_one_direction() {
        let o = owner(&json!({"websocket": true, "ws_rules": {"ws_dir": "s2c"}})).expect("owner");
        let flow = kage_engine::Flow::new(
            std::sync::Arc::new(kage_engine::ConnContext::new(std::sync::Arc::new(
                kage_engine::ClientConn::new(None),
            ))),
            kage_engine::FlowRequest::new(
                "GET".into(),
                "http://a.test/ws".parse().expect("uri"),
                "HTTP/1.1".into(),
                kage_engine::Headers::new(),
                "a.test".into(),
            ),
        );
        let frame = |from_client| kage_engine::WsFrame {
            from_client,
            binary: false,
            content: b"x".to_vec(),
            ..Default::default()
        };
        let held = |w: &kage_engine::WsFrame| {
            o.matches(
                &HoldCtx {
                    tag: "agent",
                    phase: InterceptPhase::Ws,
                    flow: &flow,
                    ws: Some(w),
                },
                "ws://a.test/ws",
            )
        };
        assert!(held(&frame(false)), "to the client");
        assert!(!held(&frame(true)), "to the server");
        let both = owner(&json!({"websocket": true})).expect("owner");
        assert!(both.rules_for(InterceptPhase::Ws).ws_from_client.is_none());
        let err = owner(&json!({"ws_dir": "up"})).expect_err("bad direction");
        assert_eq!(err.message, "ws_dir must be c2s or s2c");
    }

    #[test]
    fn owner_json_echoes_ws_dir() {
        let o = owner(&json!({"ws_dir": "c2s", "ws_rules": {"ws_dir": "s2c"}})).expect("owner");
        let j = owner_json(&o);
        assert_eq!(j["ws_dir"], "c2s");
        assert_eq!(j["ws_rules"]["ws_dir"], "s2c");
    }

    #[test]
    fn phase_rules_must_be_maps() {
        let err = owner(&json!({"response_rules": 5})).expect_err("a number");
        assert_eq!(err.message, "response_rules must be an object");
        let err = owner(&json!({"ws_rules": [1]})).expect_err("an array");
        assert_eq!(err.message, "ws_rules must be an object");
        let err = owner(&json!({"response_rules": {"hosts": ["a.test"]}})).expect_err("a typo");
        assert!(
            err.message
                .starts_with("response_rules.hosts is not a matcher"),
            "{}",
            err.message
        );
        let err = owner(&json!({"ws_rules": {"scope": "out"}})).expect_err("a bad scope");
        assert!(
            err.message.contains("scope must be in or all"),
            "{}",
            err.message
        );
        let o = owner(&json!({"ws_rules": "{\"host\": [\"c.test\"]}"})).expect("JSON text");
        assert_eq!(o.rules_for(InterceptPhase::Ws).hosts, ["c.test"]);
    }

    #[tokio::test]
    async fn icpt_show_and_get_mask_vault_secrets_in_text_and_binary_held_items() {
        use kage_engine::Breakpoint as _;

        let td = super::super::http::test_support::TestDaemon::new("icpt-mask");
        let secret = "sk_live_icpt_secret_42";
        td.cx
            .d
            .vault
            .secret_set(None, "token", "icpt_tok", secret.as_bytes(), &json!({}))
            .expect("secret");
        install_hooks(&td.cx.d);
        td.call("icpt.on", json!({"sources": [""], "scope": "all"}))
            .await
            .expect("icpt.on");

        // Hold two requests: one UTF-8 body, one binary (base64) body, both carrying the vault secret.
        let spawn_hold = |d: Arc<Daemon>, body: Vec<u8>| {
            tokio::spawn(async move {
                let mut headers = kage_engine::Headers::new();
                headers.set("Host", "a.test");
                headers.set("X-Api-Key", secret);
                headers.set("Authorization", format!("Bearer {secret}"));
                let mut req = kage_engine::FlowRequest::new(
                    "POST".into(),
                    format!("http://a.test/hit?k={secret}")
                        .parse()
                        .expect("uri"),
                    "HTTP/1.1".into(),
                    headers,
                    "a.test".into(),
                );
                req.body = body;
                let mut flow = kage_engine::Flow::new(
                    Arc::new(kage_engine::ConnContext::new(Arc::new(
                        kage_engine::ClientConn::new(None),
                    ))),
                    req,
                );
                let ic = d.traffic.intercept();
                ic.request(&mut flow).await
            })
        };

        let mut bin_body = vec![0xff, 0xfe, 0x00];
        bin_body.extend_from_slice(secret.as_bytes());
        bin_body.push(0x80);
        let t1 = spawn_hold(
            Arc::clone(&td.cx.d),
            format!("payload={secret}").into_bytes(),
        );
        let t2 = spawn_hold(Arc::clone(&td.cx.d), bin_body);

        for _ in 0..100 {
            if td.cx.d.traffic.intercept().held_len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let items = td.cx.d.traffic.intercept().items();
        assert_eq!(items.len(), 2);
        let text_item = items.iter().find(|i| !i.body_base64).expect("text item");
        let bin_item = items.iter().find(|i| i.body_base64).expect("binary item");

        // In exec mode (and direct mode) with vault.reveal=never: icpt.show and icpt.get must mask!
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "never".into());
        let mut exec_cx = td.cx.clone();
        exec_cx.exec = true;
        let show_res = td
            .cx
            .d
            .registry()
            .call(
                exec_cx.clone(),
                "icpt.show",
                json!({"id": text_item.id.to_string()}),
            )
            .await
            .expect("icpt.show");
        let show_text = show_res["text"].as_str().expect("text");
        assert!(
            !show_text.contains(secret),
            "icpt.show leaked secret: {show_text}"
        );
        assert!(show_text.contains("‹"), "{show_text}");

        let get_text = td
            .cx
            .d
            .registry()
            .call(
                exec_cx.clone(),
                "icpt.get",
                json!({"id": text_item.id.to_string()}),
            )
            .await
            .expect("icpt.get text");
        let dump = get_text.to_string();
        assert!(
            !dump.contains(secret),
            "icpt.get text leaked secret: {dump}"
        );
        assert!(get_text["url"].as_str().unwrap().contains("‹"));
        assert!(get_text["body"].as_str().unwrap().contains("‹"));

        let get_bin = td
            .cx
            .d
            .registry()
            .call(
                exec_cx.clone(),
                "icpt.get",
                json!({"id": bin_item.id.to_string()}),
            )
            .await
            .expect("icpt.get bin");
        assert_eq!(get_bin["body_base64"], true);
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(get_bin["body"].as_str().unwrap())
            .expect("valid base64");
        assert!(
            !decoded
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "icpt.get binary base64 body leaked secret"
        );
        assert!(
            decoded.windows("‹".len()).any(|w| w == "‹".as_bytes()),
            "icpt.get binary body missing mask"
        );

        // In a default writable session (vault.reveal unset), even with reveal=true in exec or
        // direct calls, vault values stay masked unless vault.reveal=always.
        td.cx.s.settings.lock().unwrap().remove("vault.reveal");
        let show_rev = td
            .cx
            .d
            .registry()
            .call(
                exec_cx.clone(),
                "icpt.show",
                json!({"id": text_item.id.to_string(), "reveal": true}),
            )
            .await
            .expect("icpt.show reveal=true");
        assert!(
            !show_rev["text"].as_str().unwrap().contains(secret),
            "icpt.show reveal=true leaked vault secret: {show_rev}"
        );
        let get_rev = td
            .cx
            .d
            .registry()
            .call(
                exec_cx.clone(),
                "icpt.get",
                json!({"id": bin_item.id.to_string(), "reveal": true}),
            )
            .await
            .expect("icpt.get bin reveal=true");
        let rev_decoded = base64::engine::general_purpose::STANDARD
            .decode(get_rev["body"].as_str().unwrap())
            .expect("valid base64");
        assert!(
            !rev_decoded
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "icpt.get reveal=true leaked binary vault secret"
        );

        // Under vault.reveal=always, icpt.get returns plaintext.
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());
        let get_revealed = td
            .cx
            .d
            .registry()
            .call(exec_cx, "icpt.get", json!({"id": text_item.id.to_string()}))
            .await
            .expect("icpt.get revealed");
        assert!(get_revealed["body"].as_str().unwrap().contains(secret));

        td.cx.d.traffic.intercept().drop_all();
        let _ = t1.await;
        let _ = t2.await;
    }
}

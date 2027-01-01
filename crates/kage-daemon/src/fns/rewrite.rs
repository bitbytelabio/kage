//! `rewrite.*` (match/replace rules) and `hook.*` (Rhai tamper hooks) on live traffic: stored
//! in `state.sqlite`, compiled into one snapshot each and installed on the proxy at start and
//! after every edit. Every rule or hook application is traced per exchange (`rewrite.trace`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_http::canonical_key;
use kage_proxy::{
    BodySide, HookDef, compile_hooks, dry_run_hook, dry_run_ws_hook, validate_hook_def,
};
use kage_rewrite::{
    Action, ApplyResult, ErrorLog, HeaderMatcher, Input, Matchers, Options, PHASE_REQUEST,
    PHASE_RESPONSE, PHASE_WS_MESSAGE, RewriteRule, Set,
};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::{Cx, Daemon};
use crate::state::db_err;
use crate::util::{now, proxy_err, rand_hex};

/// Run-time rule errors, kept across reloads.
pub(crate) type RuleErrors = Arc<ErrorLog>;

/// Why each enabled rule or hook was left out of the compiled snapshot, by id.
pub(crate) type LoadErrors = BTreeMap<i64, String>;

const MATCH_OPTS: &[(&str, &str, &str)] = &[
    ("methods", "array", "match: methods (any of)"),
    ("host", "string", "match: host (exact or *.suffix)"),
    ("url_regex", "string", "match: regex on path?query"),
    (
        "header",
        "array",
        "match: request headers `Name` (present) or `Name: regex`",
    ),
    ("body_regex", "string", "match: request body regex"),
    (
        "status",
        "array",
        "match (response): `404` or `4xx`, any of",
    ),
    (
        "resp_header",
        "array",
        "match (response): `Name` or `Name: regex`",
    ),
    ("resp_body_regex", "string", "match (response): body regex"),
    (
        "direction",
        "string",
        "ws_message (rewrite only): c2s or s2c (default both)",
    ),
    ("scope", "string", "rewrite only: in or out (default any)"),
];

/// The per-instance key of sensitive-value fingerprints in traces.
fn trace_key(d: &Daemon) -> Vec<u8> {
    const K: &str = "rewrite.trace_key";
    if let Some(k) = d.state.kv_get(K) {
        return k.into_bytes();
    }
    let k = rand_hex(32);
    let _ = d.state.kv_set(K, &k);
    k.into_bytes()
}

fn load_rules(d: &Daemon) -> Result<Vec<RewriteRule>, CallError> {
    let c = d.state.conn();
    let mut stmt = c
        .prepare("SELECT id, rule FROM rewrite_rules ORDER BY id")
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .map_err(db_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, raw) = row.map_err(db_err)?;
        let mut rule: RewriteRule = serde_json::from_str(&raw).unwrap_or_default();
        rule.id = id;
        out.push(rule);
    }
    Ok(out)
}

fn hook_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HookDef> {
    let matchers: String = r.get(5)?;
    Ok(HookDef {
        id: r.get(0)?,
        name: r.get(1)?,
        enabled: r.get::<_, i64>(2)? != 0,
        phase: r.get(3)?,
        priority: r.get(4)?,
        matchers: serde_json::from_str(&matchers).unwrap_or_default(),
        source: r.get(6)?,
        version: r.get(7)?,
        note: r.get(8)?,
        source_sha256: String::new(),
        tag_prefix: String::new(),
        skip_tags: Vec::new(),
    })
}

const HOOK_COLS: &str = "id,name,enabled,phase,priority,matchers,source,version,note";

fn load_hooks(d: &Daemon) -> Result<Vec<HookDef>, CallError> {
    let c = d.state.conn();
    let mut stmt = c
        .prepare(&format!("SELECT {HOOK_COLS} FROM tamper_hooks ORDER BY id"))
        .map_err(db_err)?;
    let rows = stmt.query_map([], hook_row).map_err(db_err)?;
    rows.collect::<rusqlite::Result<_>>().map_err(db_err)
}

fn get_hook(d: &Daemon, id: i64) -> Result<HookDef, CallError> {
    d.state
        .conn()
        .query_row(
            &format!("SELECT {HOOK_COLS} FROM tamper_hooks WHERE id=?"),
            params![id],
            hook_row,
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| CallError::not_found(format!("no hook {id}")).with_hint("kage hook ls"))
}

/// Compiles the stored rules and hooks and installs them on the proxy; returns the load error
/// of each enabled rule and hook left out.
pub(crate) fn reload(d: &Daemon) -> Result<(LoadErrors, LoadErrors), CallError> {
    let _g = d.rewrite_reload.lock().unwrap_or_else(|e| e.into_inner());
    let key = trace_key(d);
    let rules = load_rules(d)?;
    let set = Set::compile(
        &rules,
        Options {
            trace_key: key.clone(),
            errors: Some(Arc::clone(&d.rewrite_errors)),
        },
    );
    let rule_errs: BTreeMap<i64, String> = set
        .load_errors()
        .iter()
        .map(|(k, v)| (*k, v.to_string()))
        .collect();
    let any_rule = rules.iter().any(|r| r.enabled);
    d.traffic.set_rewrite_rules(any_rule.then(|| Arc::new(set)));

    let hooks = load_hooks(d)?;
    let (hs, errs) = compile_hooks(&hooks, &key);
    let hook_errs: BTreeMap<i64, String> = errs.iter().map(|(k, v)| (*k, v.to_string())).collect();
    let any_hook = hooks.iter().any(|h| h.enabled);
    d.traffic.set_tamper_hooks(any_hook.then(|| Arc::new(hs)));
    Ok((rule_errs, hook_errs))
}

fn header_matchers(items: Vec<String>) -> Vec<HeaderMatcher> {
    items
        .into_iter()
        .map(|h| match h.split_once(':') {
            Some((n, re)) => HeaderMatcher {
                name: n.trim().to_owned(),
                value_regex: re.trim().to_owned(),
            },
            None => HeaderMatcher {
                name: h.trim().to_owned(),
                value_regex: String::new(),
            },
        })
        .collect()
}

fn matchers_of(a: &Args<'_>) -> Matchers {
    let mut m = Matchers::default();
    merge_matchers(&mut m, a);
    m
}

/// Overwrites each matcher given in `a`, keeping the others.
fn merge_matchers(m: &mut Matchers, a: &Args<'_>) {
    let has = |k: &str| a.get(k).is_some();
    if has("methods") {
        m.methods = a.strings("methods");
    }
    if has("host") {
        m.host = a.str_or("host", "");
    }
    if has("url_regex") {
        m.url_regex = a.str_or("url_regex", "");
    }
    if has("header") {
        m.headers = header_matchers(a.strings("header"));
    }
    if has("body_regex") {
        m.body_regex = a.str_or("body_regex", "");
    }
    if has("status") {
        m.status = a.strings("status");
    }
    if has("resp_header") {
        m.resp_headers = header_matchers(a.strings("resp_header"));
    }
    if has("resp_body_regex") {
        m.resp_body_regex = a.str_or("resp_body_regex", "");
    }
    if has("direction") {
        m.direction = a.str_or("direction", "");
    }
    if has("scope") {
        m.scope = a.str_or("scope", "");
    }
}

/// A recorded WebSocket message of exchange `from` as rule or hook input: its bytes (vault
/// values masked unless `reveal`), whether the client sent it, and whether it is binary.
fn recorded_ws_message(
    cx: &Cx,
    from: &str,
    seq: i64,
    reveal: bool,
) -> Result<(Vec<u8>, bool, bool), CallError> {
    let h = Handle::id_of(from, Kind::Exchange).map_err(|e| CallError::usage(e.to_string()))?;
    let m =
        cx.d.traffic
            // As its sender sent it: what the rule or hook saw.
            .stream_message_at(&h.id, seq, kage_proxy::Version::Original)
            .map_err(proxy_err)?
            .ok_or_else(|| {
                CallError::not_found(format!("no message {seq}"))
                    .with_hint("list message seqs with: kage ws messages ID")
            })?;
    let binary = m.encoding == "base64";
    let mut body = if binary {
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            m.payload.as_bytes(),
        )
        .unwrap_or_default()
    } else {
        m.payload.into_bytes()
    };
    if !reveal && (!cx.exec || cx.s.reveal_never()) && !cx.s.reveal_always() {
        let pairs = cx.d.mask_pairs(&cx.s);
        if !pairs.is_empty() {
            body = crate::daemon::mask_bytes(&body, &pairs);
        }
    }
    Ok((body, m.direction == "c2s", binary))
}

/// The message a `ws_message` rule test runs on.
#[derive(Debug, PartialEq, Eq)]
enum WsInput {
    /// A recorded message of the exchange, by seq.
    Recorded(i64),
    Typed {
        message: String,
        from_server: bool,
    },
}

/// The ws input of a `rewrite.test` call (`None` for other phases).
fn ws_test_input(a: &Args<'_>, ws: bool) -> Result<Option<WsInput>, CallError> {
    if !ws {
        return Ok(None);
    }
    if let Some(seq) = a.i64("seq")? {
        return Ok(Some(WsInput::Recorded(seq)));
    }
    let message = a.text("message").ok_or_else(|| {
        CallError::usage("a ws_message rule needs seq (a recorded message) or message")
            .with_hint("pass seq (recorded message number) or message")
    })?;
    Ok(Some(WsInput::Typed {
        message,
        from_server: a.bool("from_server")?,
    }))
}

/// Largest stored body `rewrite.test` runs a rule against.
const REWRITE_BODY: u64 = 4 << 20;

/// Reads a `map_local` file (confined to the project, DR-3).
type ReadLocal<'a> = &'a dyn Fn(&str) -> Result<Vec<u8>, CallError>;

/// The `map_local` reader of `d`: a regular project file of at most 10 MiB.
fn local_reader(d: &Daemon) -> impl Fn(&str) -> Result<Vec<u8>, CallError> + '_ {
    move |p| {
        crate::confine::read_confined(d, p, kage_rewrite::MAX_RESPOND_BODY as u64, "map_local")
            .map(|(_, bytes)| bytes)
    }
}

/// Actions from `actions` (maps) and the shortcut options.
fn actions_of(a: &Args<'_>, read: ReadLocal<'_>) -> Result<Vec<Action>, CallError> {
    let sensitive = a.bool("sensitive")?;
    let mut out: Vec<Action> = match a.get("actions") {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| CallError::usage(format!("actions: {e}")))?,
        None => Vec::new(),
    };
    let act = |typ: &str, name: &str, regex: &str, value: &str| Action {
        typ: typ.to_owned(),
        name: name.to_owned(),
        regex: regex.to_owned(),
        value: value.to_owned(),
        literal: false,
        sensitive,
    };
    for h in a.strings("set_header") {
        let (n, v) = h.split_once(':').ok_or_else(|| {
            CallError::usage(format!("set_header {h:?}: use `Name: value`"))
                .with_hint("pass \"Name: value\", e.g. \"X-Test: 1\"")
        })?;
        out.push(act(kage_rewrite::ACTION_SET_HEADER, n.trim(), "", v.trim()));
    }
    for n in a.strings("del_header") {
        out.push(act(kage_rewrite::ACTION_DELETE_HEADER, n.trim(), "", ""));
    }
    if let Some(v) = a.text("set_body") {
        out.push(act(kage_rewrite::ACTION_SET_BODY, "", "", &v));
    }
    if let Some(v) = a.str("set_status") {
        out.push(act(kage_rewrite::ACTION_SET_STATUS, "", "", &v));
    }
    if let Some(v) = a.str("set_method") {
        out.push(act(kage_rewrite::ACTION_SET_METHOD, "", "", &v));
    }
    if let Some(v) = a.str("set_path") {
        out.push(act(kage_rewrite::ACTION_SET_PATH_QUERY, "", "", &v));
    }
    if let Some(re) = a.str("replace") {
        let with = a.str_or("with", "");
        let target = a.str_or("in", "body");
        let x = match target.as_str() {
            "body" => act(kage_rewrite::ACTION_REPLACE_BODY, "", &re, &with),
            "url" => act(kage_rewrite::ACTION_REPLACE_URL, "", &re, &with),
            t => match t.strip_prefix("header:") {
                Some(name) => act(kage_rewrite::ACTION_REPLACE_HEADER, name, &re, &with),
                None => {
                    return Err(CallError::usage(format!(
                        "in must be body, url or header:Name, got {t:?}"
                    ))
                    .with_hint("pass in: \"body\", \"url\", or \"header:Name\""));
                }
            },
        };
        out.push(x);
    }
    let canned = match (a.str("map_local"), a.text("respond_body")) {
        (Some(_), Some(_)) => {
            return Err(CallError::usage("map_local and respond_body are exclusive")
                .with_hint("pass either map_local or respond_body, not both"));
        }
        (Some(path), None) => Some((read(&path)?, content_type_of(&path))),
        (None, Some(text)) => Some((text.into_bytes(), kage_mime::TEXT_UTF8)),
        (None, None) => None,
    };
    if let Some((body, guessed)) = canned {
        let status = a.i64_or("status_code", 200)?;
        let content_type = a.str("content_type").unwrap_or_else(|| guessed.to_owned());
        let value = json!({
            "status": status,
            "headers": [["Content-Type", content_type]],
            "body_b64": STANDARD.encode(&body),
        });
        out.push(act(
            kage_rewrite::ACTION_RESPOND,
            "",
            "",
            &value.to_string(),
        ));
    }
    if let Some(v) = a.str("map_remote") {
        out.push(act(kage_rewrite::ACTION_SET_TARGET, "", "", &v));
    }
    Ok(out)
}

/// The Content-Type `map_local` sends for a file, from its extension.
fn content_type_of(path: &str) -> &'static str {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .and_then(kage_mime::by_extension)
        .map_or(
            kage_mime::APPLICATION_OCTET_STREAM,
            kage_mime::MimeType::mime,
        )
}

/// Checks a rule's `set_target` (`map_remote`) origins against egress enforcement: an agent
/// choosing where proxied requests go is agent egress (DR-1). Runs on a blocking thread.
fn check_targets(cx: &Cx, rule: &RewriteRule) -> Result<(), CallError> {
    let targets: Vec<&str> = rule
        .actions
        .iter()
        .flatten()
        .filter(|act| act.typ == kage_rewrite::ACTION_SET_TARGET)
        .map(|act| act.value.as_str())
        .collect();
    if targets.is_empty() {
        return Ok(());
    }
    tokio::runtime::Handle::current().block_on(async {
        for t in targets {
            crate::egress::check(cx, t).await?;
        }
        Ok(())
    })
}

fn rule_of(a: &Args<'_>, read: ReadLocal<'_>) -> Result<RewriteRule, CallError> {
    if let Some(r) = a.get("rule") {
        return serde_json::from_value(r.clone())
            .map_err(|e| CallError::usage(format!("rule: {e}")));
    }
    Ok(RewriteRule {
        id: 0,
        name: a.req_str("name")?,
        enabled: !a.bool("disabled")?,
        phase: a.str_or("phase", PHASE_REQUEST),
        priority: a.i64_or("priority", 0)?,
        matchers: matchers_of(a),
        actions: Some(actions_of(a, read)?),
        note: a.str_or("note", ""),
    })
}

/// Respond bodies `rewrite.ls` shows in full: a longer one is a `<N bytes>` placeholder.
const SHOWN_RESPOND: usize = 1024;

/// The placeholder `rewrite.ls` shows instead of `act`'s value, when it hides it.
fn redacted(act: &Action) -> Option<String> {
    if act.sensitive {
        Some("<sensitive>".to_owned())
    } else if act.typ == kage_rewrite::ACTION_RESPOND && act.value.len() > SHOWN_RESPOND {
        Some(format!("<{} bytes>", act.value.len()))
    } else {
        None
    }
}

/// `new` (a replacement from a client that read `rewrite.ls`) with each placeholder value
/// given its stored value back where nothing else about the action changed: the stored action
/// at the same index equals it but for the value, and for a sensitive one the rule's phase and
/// matchers are unchanged too (the secret goes where it went, never elsewhere or in the clear).
fn restore_redacted(new: &mut RewriteRule, old: &RewriteRule) {
    let same_route = new.phase == old.phase && new.matchers == old.matchers;
    let (Some(acts), Some(prev)) = (new.actions.as_mut(), old.actions.as_ref()) else {
        return;
    };
    for (act, p) in acts.iter_mut().zip(prev) {
        let same = Action {
            value: String::new(),
            ..act.clone()
        } == Action {
            value: String::new(),
            ..p.clone()
        };
        if same
            && (!p.sensitive || same_route)
            && redacted(p).as_deref() == Some(act.value.as_str())
        {
            act.value.clone_from(&p.value);
        }
    }
}

/// The index of an inline action still holding a `rewrite.ls` placeholder.
fn placeholder_action(rule: &RewriteRule) -> Option<usize> {
    rule.actions.iter().flatten().position(|a| {
        a.value == "<sensitive>"
            || (a.typ == kage_rewrite::ACTION_RESPOND
                && a.value
                    .strip_prefix('<')
                    .and_then(|v| v.strip_suffix(" bytes>"))
                    .is_some_and(|n| n.parse::<usize>().is_ok()))
    })
}

/// `r` as `rewrite.ls` shows it: hidden values replaced by their placeholders.
fn shown_rule(r: &RewriteRule) -> Value {
    let mut v = serde_json::to_value(r).unwrap_or_default();
    if let Some(acts) = v.get_mut("actions").and_then(Value::as_array_mut) {
        for (x, act) in acts.iter_mut().zip(r.actions.iter().flatten()) {
            if let Some(p) = redacted(act) {
                x["value"] = json!(p);
            }
        }
    }
    v
}

fn rule_json(d: &Daemon, r: &RewriteRule, load_err: Option<&String>) -> Value {
    let mut v = shown_rule(r);
    if let Some(e) = d.rewrite_errors.get(r.id) {
        v["last_error"] = json!(e);
    }
    if let Some(e) = load_err {
        v["load_error"] = json!(e);
    }
    v
}

fn hook_json(d: &Daemon, h: &HookDef, load_err: Option<&String>, with_source: bool) -> Value {
    let mut v = json!({
        "id": h.id, "name": h.name, "enabled": h.enabled, "phase": h.phase,
        "priority": h.priority, "matchers": h.matchers, "version": h.version, "note": h.note,
        "lines": h.source.lines().count(),
    });
    if with_source {
        v["source"] = json!(h.source);
    }
    if let Some(e) = d.traffic.tamper_hooks().and_then(|s| s.last_error(h.id)) {
        v["last_error"] = json!(e);
    }
    if let Some(e) = load_err {
        v["load_error"] = json!(e);
    }
    v
}

pub(super) fn id_arg(a: &Args<'_>) -> Result<i64, CallError> {
    let raw = a.req_str("id")?;
    raw.trim().parse().map_err(|_| {
        let cmd = a.func.split('.').next().unwrap_or_default();
        CallError::usage(format!("{}: id must be a number, got {raw:?}", a.func))
            .with_hint(format!("list ids with: kage {cmd} ls"))
    })
}

/// `s` with every byte that is not printable ASCII (a mask's `‹ ›` and spaces) percent-encoded.
fn uri_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_graphic() {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A recorded exchange as rewrite input: the request as sent and the response as received.
/// Credential headers are redacted and vault values masked unless `reveal` (or running inside a
/// normal `exec` session without `vault.reveal=never`).
fn input_of(
    cx: &Cx,
    raw: &str,
    reveal: bool,
) -> Result<(kage_rewrite::Request, kage_rewrite::Response), CallError> {
    let h = Handle::id_of(raw, Kind::Exchange).map_err(|e| CallError::usage(e.to_string()))?;
    // As the client sent the request and the server the response: what rules and hooks saw.
    let version = kage_proxy::Version::Original;
    let parts =
        cx.d.traffic
            .exchange_parts_at(&h.id, version)
            .map_err(proxy_err)?;
    let redact = !reveal && (!cx.exec || cx.s.reveal_never());
    let mask_pairs = (redact && !cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
    let mask_str = |s: String| -> String {
        match &mask_pairs {
            Some(pairs) if !pairs.is_empty() => crate::daemon::mask_text(&s, pairs),
            _ => s,
        }
    };
    let header = |head: &str| {
        let head = if redact {
            kage_view::redact_head(head)
        } else {
            head.to_owned()
        };
        let mut m = kage_rewrite::Header::new();
        for (k, v) in head.lines().skip(1).filter_map(|l| l.split_once(':')) {
            let val = mask_str(v.trim().to_owned());
            m.entry(canonical_key(k.trim()))
                .or_default()
                .push(val.into_bytes());
        }
        m
    };
    let body = |side| -> Result<Vec<u8>, CallError> {
        match cx
            .d
            .traffic
            .read_body_at(&h.id, side, version, false, 0, REWRITE_BODY)
        {
            Ok(b) if (b.data.len() as u64) < b.total => Err(CallError::usage(
                "rewrite.test: body over 4 MiB; test against a smaller exchange",
            )
            .with_hint("pick an exchange with body <= 4 MiB")),
            Ok(b) => {
                let Some(pairs) = mask_pairs.as_ref().filter(|p| !p.is_empty()) else {
                    return Ok(b.data);
                };
                // A value inside a Content-Encoding cannot be masked in the bytes a hook sees.
                if let Ok(d) =
                    cx.d.traffic
                        .read_body_at(&h.id, side, version, true, 0, REWRITE_BODY)
                    && d.decoded
                    && crate::daemon::mask_bytes(&d.data, pairs) != d.data
                {
                    return Err(CallError::new(
                        "reveal_denied",
                        "the encoded body holds a vault value that cannot be masked in it",
                        kage_rpc::exit::DAEMON,
                    )
                    .with_hint("test against another exchange, or pass reveal (audited)"));
                }
                Ok(crate::daemon::mask_bytes(&b.data, pairs))
            }
            Err(_) => Ok(Vec::new()),
        }
    };
    // Masks hold spaces and non-ASCII: percent-encoded so the URL still parses masked.
    let url = uri_safe(&mask_str(parts.meta.url.clone()))
        .parse::<http::Uri>()
        .map_err(|e| CallError::runtime(format!("stored url: {e}")))?;
    Ok((
        kage_rewrite::Request {
            method: parts.meta.method.clone(),
            url,
            header: header(&parts.req_head),
            body: body(BodySide::Req)?,
        },
        kage_rewrite::Response {
            status: i64::from(parts.meta.status),
            header: header(&parts.resp_head),
            body: body(BodySide::Resp)?,
        },
    ))
}

/// The Content-Type of a rewrite header map (`""` when none).
fn content_type(h: &kage_rewrite::Header) -> Cow<'_, str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .and_then(|(_, vs)| vs.first())
        .map_or(Cow::Borrowed(""), |v| String::from_utf8_lossy(v))
}

/// The Content-Type a WebSocket text message has (RFC 6455: UTF-8).
const WS_TEXT: &str = "text/plain; charset=utf-8";

/// The first 1024 bytes of a body as text in its charset, and its size when longer.
fn clip(content_type: &str, b: &[u8]) -> String {
    let s = kage_charset::decode(content_type, &b[..b.len().min(1024)]).into_owned();
    if b.len() > 1024 {
        format!("{s}…[{} bytes]", b.len())
    } else {
        s
    }
}

/// Header names added, removed or changed between two header maps.
fn header_delta(a: &kage_rewrite::Header, b: &kage_rewrite::Header) -> Value {
    let mut out = Vec::new();
    for (k, v) in b {
        match a.get(k) {
            None => out.push(json!({"+": k, "value": String::from_utf8_lossy(v.first().map_or(&[][..], Vec::as_slice))})),
            Some(old) if old != v => out.push(json!({"~": k, "value": String::from_utf8_lossy(v.first().map_or(&[][..], Vec::as_slice))})),
            Some(_) => {}
        }
    }
    for k in a.keys().filter(|k| !b.contains_key(*k)) {
        out.push(json!({"-": k}));
    }
    Value::Array(out)
}

/// What a dry run changed, plus its trace.
fn apply_json(
    phase: &str,
    req: &kage_rewrite::Request,
    resp: &kage_rewrite::Response,
    r: &ApplyResult,
) -> Value {
    let trace: Vec<Value> = r
        .lines
        .iter()
        .map(|l| json!({"kind": l.source_kind, "rule": l.rule_id, "hook": l.hook_id, "action": l.action, "field": l.field, "outcome": l.outcome, "reason": l.reason}))
        .collect();
    let mut v = json!({"phase": phase, "changed": r.changed, "trace": trace});
    if phase == PHASE_REQUEST {
        if r.request.method != req.method {
            v["method"] = json!(r.request.method);
        }
        if r.request.url != req.url {
            v["url"] = json!(r.request.url.to_string());
        }
        v["headers"] = header_delta(&req.header, &r.request.header);
        if r.request.body != req.body {
            v["body"] = json!(clip(&content_type(&r.request.header), &r.request.body));
        }
        if let Some(c) = &r.respond {
            let headers: Vec<Value> = c
                .header
                .iter()
                .flat_map(|(k, vs)| {
                    vs.iter()
                        .map(move |x| json!([k, String::from_utf8_lossy(x)]))
                })
                .collect();
            v["respond"] =
                json!({"status": c.status, "headers": headers, "body_len": c.body.len()});
        }
    } else {
        if r.response.status != resp.status {
            v["status"] = json!(r.response.status);
        }
        v["headers"] = header_delta(&resp.header, &r.response.header);
        if r.response.body != resp.body {
            v["body"] = json!(clip(&content_type(&r.response.header), &r.response.body));
        }
    }
    v
}

fn hook_from_args(a: &Args<'_>, base: Option<HookDef>) -> Result<HookDef, CallError> {
    let mut h = base.unwrap_or_else(|| HookDef {
        enabled: true,
        phase: PHASE_REQUEST.to_owned(),
        version: 1,
        ..HookDef::default()
    });
    if let Some(n) = a.str("name") {
        h.name = n;
    }
    if let Some(p) = a.str("phase") {
        h.phase = p;
    }
    if let Some(s) = a.str("source") {
        if h.id != 0 && s != h.source {
            h.version += 1;
        }
        h.source = s;
    }
    if let Some(p) = a.i64("priority")? {
        h.priority = i32::try_from(p).map_err(|_| {
            CallError::usage("priority out of range").with_hint("pass a 32-bit signed integer")
        })?;
    }
    if a.get("enabled").is_some() {
        h.enabled = a.bool("enabled")?;
    }
    if a.get("disabled").is_some() {
        h.enabled = !a.bool("disabled")?;
    }
    if let Some(n) = a.text("note") {
        h.note = n;
    }
    merge_matchers(&mut h.matchers, a);
    validate_hook_def(&h).map_err(|e| CallError::usage(e.to_string()))?;
    Ok(h)
}

fn reload_json(d: &Daemon, v: &mut Value) -> Result<(), CallError> {
    let (rule_errs, hook_errs) = reload(d)?;
    if !rule_errs.is_empty() {
        v["rule_load_errors"] = json!(rule_errs);
    }
    if !hook_errs.is_empty() {
        v["hook_load_errors"] = json!(hook_errs);
    }
    Ok(())
}

pub(super) fn register(r: &mut Registry<Cx>) {
    let mut add_opts: Vec<(&str, &str, &str)> = vec![
        ("name", "string", "rule name"),
        (
            "phase",
            "string",
            "request (default), response or ws_message",
        ),
        ("priority", "int", "lower runs first (default 0)"),
        ("disabled", "bool", "store it disabled"),
        ("note", "string", "free text"),
    ];
    add_opts.extend_from_slice(MATCH_OPTS);
    add_opts.extend_from_slice(&[
        ("set_header", "array", "`Name: value` to set"),
        ("del_header", "array", "header names to delete"),
        (
            "replace",
            "string",
            "regex to replace (with --with, in --in)",
        ),
        ("with", "string", "replacement template ($1, ${name})"),
        ("in", "string", "body (default), url or header:Name"),
        ("set_body", "string", "new body"),
        ("set_status", "int", "new status (response)"),
        ("set_method", "string", "new method (request)"),
        ("set_path", "string", "new path?query (request)"),
        (
            "map_local",
            "path",
            "answer from this file (request; ≤ 10 MiB; snapshot at add time; re-add to refresh)",
        ),
        ("respond_body", "string", "answer with this text (request)"),
        (
            "status_code",
            "int",
            "map_local/respond_body status (default 200)",
        ),
        (
            "content_type",
            "string",
            "map_local/respond_body Content-Type (default from the file extension)",
        ),
        (
            "map_remote",
            "string",
            "send to scheme://host[:port] instead, path and query kept (request)",
        ),
        (
            "actions",
            "array",
            "full actions: [{type, name, regex, value, literal, sensitive}]",
        ),
        (
            "sensitive",
            "bool",
            "keep shortcut values out of outputs and traces",
        ),
        (
            "rule",
            "map",
            "a whole rule {name, phase, priority, enabled, matchers, actions, note}",
        ),
    ]);
    let add_opts: &'static [(&'static str, &'static str, &'static str)] =
        Box::leak(add_opts.into_boxed_slice());
    let mut test_opts = vec![
        (
            "id",
            "int",
            "stored rule id (else an inline rule from the rewrite.add options)",
        ),
        (
            "reveal",
            "bool",
            "feed unredacted credential headers and unmasked vault values (audited)",
        ),
        (
            "seq",
            "int",
            "ws_message: a recorded message of the exchange",
        ),
        ("message", "string", "ws_message: a message to test instead"),
        (
            "from_server",
            "bool",
            "ws_message: --message came from the server",
        ),
    ];
    test_opts.extend_from_slice(add_opts);
    let test_opts: &'static [(&'static str, &'static str, &'static str)] =
        Box::leak(test_opts.into_boxed_slice());

    r.register(
        FnDesc::new("rewrite.ls", Effect::Reads)
            .doc("Lists live match/replace rules in execution order with last_error and load_error. Sensitive action values and respond bodies > 1 KiB show as placeholders. Returns {items, meta: {total, active}}.")
            .example(r#"rewrite.ls().items"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            blocking(cx, |cx| {
                let mut rules = load_rules(&cx.d)?;
                rules.sort_by_key(|r| (r.priority, r.id));
                let errs = cx.d.traffic.rewrite_rules().map(|s| s.load_errors().iter().map(|(k, v)| (*k, v.to_string())).collect::<BTreeMap<_, _>>()).unwrap_or_default();
                let items: Vec<Value> = rules.iter().map(|r| rule_json(&cx.d, r, errs.get(&r.id))).collect();
                Ok(json!({"items": items, "meta": {"total": items.len(), "active": cx.d.traffic.rewrite_rules().is_some()}}))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("rewrite.add", Effect::Mutates)
            .doc("Adds a live match/replace rule (AND matchers; actions run in order: method/URL, del_header, set/replace header, body, status). Use shortcuts (set_header, del_header, replace+with+in, set_body, set_status, set_method, set_path, map_local/respond_body with status_code/content_type, map_remote) or full actions/rule maps. Changes are traced per exchange (rewrite.trace). Returns {id, rule}.")
            .example("rewrite.add(#{name: \"no-csp\", phase: \"response\", host: \"*.example.com\", del_header: [\"Content-Security-Policy\"]})")
            .returns("map")
            .opts(add_opts)
            .enum_values("phase", &[PHASE_REQUEST, PHASE_RESPONSE, PHASE_WS_MESSAGE])
            .enum_values("direction", &["c2s", "s2c"])
            .enum_values("scope", &["in", "out"]),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("rewrite.add", &v);
                let mut rule = rule_of(&a, &local_reader(&cx.d))?;
                rule.id = 0;
                kage_rewrite::validate(&rule).map_err(|e| CallError::usage(format!("invalid rule: {e}")))?;
                check_targets(&cx, &rule)?;
                let raw = serde_json::to_string(&rule).map_err(|e| CallError::runtime(e.to_string()))?;
                let id = {
                    let c = cx.d.state.conn();
                    c.execute("INSERT INTO rewrite_rules(rule,session,updated) VALUES(?,?,?)", params![raw, cx.s.id, now()]).map_err(db_err)?;
                    c.last_insert_rowid()
                };
                rule.id = id;
                let mut out = json!({"id": id, "rule": rule_json(&cx.d, &rule, None)});
                reload_json(&cx.d, &mut out)?;
                Ok(out)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("rewrite.set", Effect::Mutates)
            .idempotent()
            .doc("Edits a rule's enabled, priority, name, or note, or replaces it whole with rule (keeping stored values behind `<sensitive>`/`<N bytes>` placeholders from rewrite.ls). Returns {id, rule}.")
            .example(r#"rewrite.set(3, #{enabled: false})"#)
            .arg("id", "int", "rule id")
            .returns("map")
            .opts(&[
                ("enabled", "bool", "enable or disable the rule"),
                ("priority", "int", "execution order; lower runs first"),
                ("name", "string", "rule name"),
                ("note", "string", "free text"),
                ("rule", "map", "replacement rule"),
            ]),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("rewrite.set", &v);
                let id = id_arg(&a)?;
                let mut rule = load_rules(&cx.d)?.into_iter().find(|r| r.id == id).ok_or_else(|| {
                    CallError::not_found(format!("no rule {id}")).with_hint("kage rewrite ls")
                })?;
                if let Some(r) = a.get("rule") {
                    let mut new: RewriteRule = serde_json::from_value(r.clone()).map_err(|e| CallError::usage(format!("rule: {e}")))?;
                    // An edit of what rewrite.ls showed keeps the values it hid.
                    restore_redacted(&mut new, &rule);
                    if let Some(i) = placeholder_action(&new) {
                        return Err(CallError::usage(format!(
                            "rule: actions[{i}] holds the placeholder rewrite.ls shows, and the action or where it applies changed: re-enter its value"
                        ))
                        .with_hint("replace the placeholder with the action's actual value"));
                    }
                    new.id = id;
                    rule = new;
                }
                if a.get("enabled").is_some() {
                    rule.enabled = a.bool("enabled")?;
                }
                if let Some(p) = a.i64("priority")? {
                    rule.priority = p;
                }
                if let Some(n) = a.str("name") {
                    rule.name = n;
                }
                if let Some(n) = a.text("note") {
                    rule.note = n;
                }
                kage_rewrite::validate(&rule).map_err(|e| CallError::usage(format!("invalid rule: {e}")))?;
                check_targets(&cx, &rule)?;
                let raw = serde_json::to_string(&rule).map_err(|e| CallError::runtime(e.to_string()))?;
                cx.d.state.conn().execute("UPDATE rewrite_rules SET rule=?, updated=? WHERE id=?", params![raw, now(), id]).map_err(db_err)?;
                cx.d.rewrite_errors.forget(id);
                let mut out = json!({"id": id, "rule": rule_json(&cx.d, &rule, None)});
                reload_json(&cx.d, &mut out)?;
                Ok(out)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("rewrite.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes a rewrite rule by id (past trace lines stay). Returns {removed}.")
            .example(r#"rewrite.rm(3)"#)
            .arg("id", "int", "rule id")
            .returns("map"),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("rewrite.rm", &v);
                let id = id_arg(&a)?;
                let n =
                    cx.d.state
                        .conn()
                        .execute("DELETE FROM rewrite_rules WHERE id=?", params![id])
                        .map_err(db_err)?;
                if n == 0 {
                    return Err(
                        CallError::not_found(format!("no rule {id}")).with_hint("kage rewrite ls")
                    );
                }
                cx.d.rewrite_errors.forget(id);
                let mut out = json!({"removed": id});
                reload_json(&cx.d, &mut out)?;
                Ok(out)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("rewrite.test", Effect::Reads)
            .escalates("reveal", Effect::Mutates)
            .doc("Dry-runs a stored rule (id) or inline rule against a recorded exchange (max 4 MiB body). Credential headers are redacted and vault values masked unless reveal=true (audited). Sends and stores nothing. Returns {phase, changed, trace, …}.")
            .example(r#"rewrite.test(ex.id, #{id: 3})"#)
            .arg("from", "string", "exchange id or handle")
            .returns("map")
            .opts(test_opts)
            .enum_values("phase", &[PHASE_REQUEST, PHASE_RESPONSE, PHASE_WS_MESSAGE])
            .enum_values("direction", &["c2s", "s2c"])
            .enum_values("scope", &["in", "out"]),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("rewrite.test", &v);
                let mut rule = if a.get("id").is_some() {
                    let id = id_arg(&a)?;
                    load_rules(&cx.d)?.into_iter().find(|r| r.id == id).ok_or_else(|| {
                        CallError::not_found(format!("no rule {id}")).with_hint("kage rewrite ls")
                    })?
                } else {
                    let mut v2 = v.clone();
                    if v2.get("name").is_none() && v2.get("rule").is_none() {
                        v2["name"] = json!("test");
                    }
                    let rule = rule_of(&Args::new("rewrite.test", &v2), &local_reader(&cx.d))?;
                    if let Some(i) = placeholder_action(&rule) {
                        return Err(CallError::usage(format!(
                            "rule: actions[{i}] holds the placeholder rewrite.ls shows, not its value; pass id to test the stored rule"
                        ))
                        .with_hint("pass id of the stored rule, or replace the placeholder value"));
                    }
                    rule
                };
                rule.enabled = true;
                kage_rewrite::validate(&rule).map_err(|e| CallError::usage(format!("invalid rule: {e}")))?;
                let reveal = a.bool("reveal")?;
                let from = a.req_str("from")?;
                let ws = ws_test_input(&a, rule.phase == PHASE_WS_MESSAGE)?;
                if reveal && !cx.exec {
                    super::vault::audit_reveal(&cx, &format!("rewrite.test/{from}"));
                }
                let (req, resp) = input_of(&cx, &from, reveal)?;
                let set = Set::compile(std::slice::from_ref(&rule), Options { trace_key: trace_key(&cx.d), errors: None });
                if let Some(ws) = ws {
                    let (body, from_client, binary) = match ws {
                        WsInput::Recorded(seq) => recorded_ws_message(&cx, &from, seq, reveal)?,
                        WsInput::Typed { message, from_server } => (message.into_bytes(), !from_server, false),
                    };
                    let scope = cx.d.scope.rules();
                    let in_scope = scope.has_includes().then(|| scope.url_in(&req.url.to_string()));
                    let r = set.apply_ws(&req, from_client, binary, &body, in_scope);
                    return Ok(json!({
                        "phase": PHASE_WS_MESSAGE,
                        "changed": r.is_some(),
                        "direction": if from_client { "c2s" } else { "s2c" },
                        "message": clip(WS_TEXT, r.as_ref().map_or(&body[..], |r| &r.body)),
                        "trace": [],
                    }));
                }
                let phase = if rule.phase == PHASE_RESPONSE { PHASE_RESPONSE } else { PHASE_REQUEST };
                // The scope matcher sees the project scope as the proxy does.
                let scope = cx.d.scope.rules();
                let in_scope = scope.has_includes().then(|| scope.url_in(&req.url.to_string()));
                let res = set.apply(phase, Input { request: req.clone(), response: resp.clone(), stream: false, is_binary: None, in_scope });
                Ok(apply_json(phase, &req, &resp, &res))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("rewrite.trace", Effect::Reads)
            .doc("Lists an exchange's rewrite trace in order: rules, hooks, Intercept edits/drops, and request guards (applied, skipped with reason, or error). Returns {items, meta: {total}}.")
            .example(r#"rewrite.trace(ex.id).items"#)
            .arg("id", "string", "exchange id or handle")
            .returns("map"),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("rewrite.trace", &v);
                let h = Handle::id_of(&a.req_str("id")?, Kind::Exchange).map_err(|e| CallError::usage(e.to_string()))?;
                // For scripts too: no later mask finds a value the clipping cut in two.
                let pairs = (!cx.s.reveal_always()).then(|| cx.d.mask_pairs(&cx.s));
                let items = cx
                    .d
                    .traffic
                    .rewrite_trace_masked(&h.id, pairs.as_deref())
                    .map_err(proxy_err)?;
                Ok(json!({"items": items, "meta": {"total": items.len()}}))
            })
            .await
        },
    );

    let mut hook_opts: Vec<(&str, &str, &str)> = vec![
        ("name", "string", "hook name"),
        (
            "phase",
            "string",
            "request (default), response or ws_message",
        ),
        (
            "source",
            "string",
            "Rhai source defining on_request(req) / on_response(req, resp) / on_ws_message(req, msg); @file reads a file",
        ),
        ("priority", "int", "lower runs first (default 0)"),
        ("enabled", "bool", "enable or disable the hook"),
        ("disabled", "bool", "store it disabled"),
        ("note", "string", "free text"),
    ];
    hook_opts.extend_from_slice(MATCH_OPTS);
    let hook_opts: &'static [(&'static str, &'static str, &'static str)] =
        Box::leak(hook_opts.into_boxed_slice());

    r.register(
        FnDesc::new("hook.ls", Effect::Reads)
            .doc("Lists Rhai tamper hooks (request, response, ws_message) with last_error and load_error. Returns {items, meta: {total, active, local_rpc}}.")
            .example(r#"hook.ls(#{source: true}).items"#)
            .returns("map")
            .opts(&[("source", "bool", "include sources (default false)")]),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("hook.ls", &v);
                let with_source = a.bool("source")?;
                let hooks = load_hooks(&cx.d)?;
                let (_, errs) = compile_hooks(&hooks, b"");
                let errs: BTreeMap<i64, String> = errs.iter().map(|(k, v)| (*k, v.to_string())).collect();
                let items: Vec<Value> = hooks.iter().map(|h| hook_json(&cx.d, h, errs.get(&h.id), with_source)).collect();
                Ok(json!({"items": items, "meta": {"total": items.len(), "active": cx.d.traffic.tamper_hooks().is_some(), "local_rpc": super::net::local_rpc()}}))
            })
            .await
        },
    );
    r.register(
        FnDesc::new("hook.add", Effect::Mutates)
            .doc("Adds a live Rhai tamper hook (fail-open, 100 ms per phase; --hook-rpc adds its timeout). Phases: fn on_request(req), fn on_response(req, resp), fn on_ws_message(req, msg) (msg.body, msg.body_text, msg.direction, msg.kind, msg.drop()). Includes the hook stdlib (codecs, crypto, JWT, TOTP, protobuf, regex, JSON); local_rpc(method, params) needs kaged --hook-rpc. direction and scope matchers are rule-only (rejected). Returns {id, hook}.")
            .example("hook.add(#{name: \"sign\", source: \"fn on_request(req) { req.set_header(\\\"X-Sig\\\", hmac_sha256_hex(\\\"k\\\", req.body_text)); }\"})")
            .returns("map")
            .opts(hook_opts)
            .enum_values("phase", &[PHASE_REQUEST, PHASE_RESPONSE, PHASE_WS_MESSAGE]),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("hook.add", &v);
                a.req_str("name")?;
                a.req_str("source")?;
                let h = hook_from_args(&a, None)?;
                let id = {
                    let c = cx.d.state.conn();
                    c.execute(
                        "INSERT INTO tamper_hooks(name,enabled,phase,priority,matchers,source,version,note,session,updated) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        params![h.name, i64::from(h.enabled), h.phase, h.priority, serde_json::to_string(&h.matchers).unwrap_or_default(), h.source, h.version, h.note, cx.s.id, now()],
                    )
                    .map_err(db_err)?;
                    c.last_insert_rowid()
                };
                let h = get_hook(&cx.d, id)?;
                let mut out = json!({"id": id, "hook": hook_json(&cx.d, &h, None, false)});
                reload_json(&cx.d, &mut out)?;
                Ok(out)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("hook.set", Effect::Mutates)
            .idempotent()
            .doc("Edits a hook's enabled, priority, name, note, matchers, phase, or source (new source bumps version). direction and scope matchers are rule-only (rejected). Returns {id, hook}.")
            .example(r#"hook.set(2, #{enabled: false})"#)
            .arg("id", "int", "hook id")
            .returns("map")
            .opts(hook_opts)
            .enum_values("phase", &[PHASE_REQUEST, PHASE_RESPONSE, PHASE_WS_MESSAGE]),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("hook.set", &v);
                let id = id_arg(&a)?;
                let h = hook_from_args(&a, Some(get_hook(&cx.d, id)?))?;
                cx.d.state
                    .conn()
                    .execute(
                        "UPDATE tamper_hooks SET name=?,enabled=?,phase=?,priority=?,matchers=?,source=?,version=?,note=?,updated=? WHERE id=?",
                        params![h.name, i64::from(h.enabled), h.phase, h.priority, serde_json::to_string(&h.matchers).unwrap_or_default(), h.source, h.version, h.note, now(), id],
                    )
                    .map_err(db_err)?;
                let mut out = json!({"id": id, "hook": hook_json(&cx.d, &h, None, false)});
                reload_json(&cx.d, &mut out)?;
                Ok(out)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("hook.rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes a tamper hook by id. Returns {removed}.")
            .example(r#"hook.rm(2)"#)
            .arg("id", "int", "hook id")
            .returns("map"),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("hook.rm", &v);
                let id = id_arg(&a)?;
                let n =
                    cx.d.state
                        .conn()
                        .execute("DELETE FROM tamper_hooks WHERE id=?", params![id])
                        .map_err(db_err)?;
                if n == 0 {
                    return Err(
                        CallError::not_found(format!("no hook {id}")).with_hint("kage hook ls")
                    );
                }
                let mut out = json!({"removed": id});
                reload_json(&cx.d, &mut out)?;
                Ok(out)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("hook.test", Effect::Reads)
            .doc("Dry-runs a stored hook (id) or inline hook (phase, source) against a recorded exchange (max 4 MiB body; ws_message uses message or seq). Credential headers are redacted and vault values masked unless reveal=true (audited); local_rpc throws instead of calling --hook-rpc. direction and scope matchers are rule-only (rejected). Returns {phase, changed, trace, …}.")
            .example(r#"hook.test(ex.id, #{id: 2})"#)
            .arg("from", "string", "exchange id or handle")
            .returns("map")
            .opts(&[
                ("id", "int", "stored hook id"),
                ("phase", "string", "inline: request, response or ws_message"),
                ("source", "string", "inline: Rhai source"),
                ("message", "string", "ws_message: the message text"),
                ("seq", "int", "ws_message: a stored message of the exchange"),
                ("from_server", "bool", "ws_message: the message comes from the server (default false)"),
                ("reveal", "bool", "feed unredacted credential headers and unmasked vault values (audited)"),
            ])
            .opts(MATCH_OPTS)
            .enum_values("phase", &[PHASE_REQUEST, PHASE_RESPONSE, PHASE_WS_MESSAGE])
            .escalates("reveal", Effect::Mutates),
        |cx: Cx, v| async move {
            blocking(cx, move |cx| {
                let a = Args::new("hook.test", &v);
                let reveal = a.bool("reveal")?;
                let def = if a.get("id").is_some() {
                    let mut h = get_hook(&cx.d, id_arg(&a)?)?;
                    h.enabled = true;
                    h
                } else {
                    let mut v2 = v.clone();
                    v2["name"] = json!("test");
                    hook_from_args(&Args::new("hook.test", &v2), None)?
                };
                let key = trace_key(&cx.d);
                let from = a.req_str("from")?;
                if reveal && !cx.exec {
                    super::vault::audit_reveal(&cx, &format!("hook.test/{from}"));
                }
                let (req, resp) = input_of(&cx, &from, reveal)?;
                if def.phase == PHASE_WS_MESSAGE {
                    let (body, from_client, binary) = if let Some(seq) = a.i64("seq")? {
                        recorded_ws_message(&cx, &from, seq, reveal)?
                    } else {
                        (a.req_text("message")?.into_bytes(), !a.bool("from_server")?, false)
                    };
                    let r = dry_run_ws_hook(&def, &req, from_client, binary, &body, &key).map_err(|e| CallError::usage(e.to_string()))?;
                    let mut out = json!({"phase": PHASE_WS_MESSAGE, "changed": r.changed, "dropped": r.dropped});
                    if r.changed && !r.dropped {
                        out["message"] = json!(clip(WS_TEXT, &r.body));
                    }
                    return Ok(out);
                }
                let res = dry_run_hook(&def, Input { request: req.clone(), response: resp.clone(), stream: false, is_binary: None, in_scope: None }, &key).map_err(|e| CallError::usage(e.to_string()))?;
                Ok(apply_json(&def.phase, &req, &resp, &res))
            })
            .await
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_files(p: &str) -> Result<Vec<u8>, CallError> {
        Err(CallError::not_found(p.to_owned()))
    }

    #[test]
    fn ws_rule_test_needs_a_message() {
        let input = |v: Value| ws_test_input(&Args::new("rewrite.test", &v), true);
        let e = input(json!({"from": "1-1"})).expect_err("no message");
        assert_eq!(
            e.message,
            "a ws_message rule needs seq (a recorded message) or message"
        );
        assert_eq!(
            input(json!({"seq": 4})).expect("seq"),
            Some(WsInput::Recorded(4))
        );
        assert_eq!(
            input(json!({"message": "hi", "from_server": true})).expect("typed"),
            Some(WsInput::Typed {
                message: "hi".into(),
                from_server: true
            })
        );
        assert_eq!(
            ws_test_input(&Args::new("rewrite.test", &json!({})), false).expect("http"),
            None
        );
    }

    #[test]
    fn hook_set_merges_matchers() {
        let base = HookDef {
            id: 1,
            name: "x".into(),
            enabled: true,
            phase: PHASE_REQUEST.into(),
            version: 1,
            source: "fn on_request(req) {}".into(),
            matchers: Matchers {
                methods: vec!["POST".into()],
                host: "a.com".into(),
                ..Matchers::default()
            },
            ..HookDef::default()
        };
        let h = hook_from_args(
            &Args::new("hook.set", &json!({"host": "b.com"})),
            Some(base),
        )
        .unwrap();
        assert_eq!(h.matchers.methods, ["POST"]);
        assert_eq!(h.matchers.host, "b.com");
    }

    #[test]
    fn hook_test_fn_desc_accepts_match_opts() {
        let reg = crate::fns::build();
        let desc = reg.get("hook.test").expect("hook.test registered");
        desc.check_args(&json!({
            "from": "1-1",
            "phase": "request",
            "source": "fn on_request(req) {}",
            "host": "example.com",
            "methods": ["POST"],
            "url_regex": "^/api/",
            "header": ["X-Test"],
            "body_regex": "foo",
            "status": ["2xx"],
            "resp_header": ["Content-Type: json"],
            "resp_body_regex": "ok",
            "direction": "c2s",
            "scope": "in",
        }))
        .expect("hook.test should accept MATCH_OPTS");
    }

    #[test]
    fn set_keeps_values_behind_ls_placeholders() {
        let act = |typ: &str, name: &str, value: &str, sensitive: bool| Action {
            typ: typ.to_owned(),
            name: name.to_owned(),
            value: value.to_owned(),
            sensitive,
            ..Action::default()
        };
        let body = json!({"status": 200, "headers": [], "body_b64": "x".repeat(2000)}).to_string();
        let stored = RewriteRule {
            id: 7,
            name: "auth".into(),
            enabled: true,
            phase: PHASE_REQUEST.into(),
            actions: Some(vec![
                act(
                    kage_rewrite::ACTION_SET_HEADER,
                    "Authorization",
                    "Bearer s3cr3t",
                    true,
                ),
                act(kage_rewrite::ACTION_RESPOND, "", &body, false),
            ]),
            ..RewriteRule::default()
        };
        // What rewrite.ls showed, renamed by the client.
        let shown: RewriteRule = serde_json::from_value(shown_rule(&stored)).expect("rule");
        assert_eq!(placeholder_action(&shown), Some(0));
        let mut edited = RewriteRule {
            name: "auth-renamed".into(),
            ..shown.clone()
        };
        restore_redacted(&mut edited, &stored);
        assert_eq!(edited.name, "auth-renamed");
        assert_eq!(edited.actions, stored.actions);
        assert_eq!(placeholder_action(&edited), None);
        assert!(kage_rewrite::validate(&edited).is_ok());

        // A real new value stays; a placeholder under another type or byte count does not
        // stand for the stored value.
        let mut changed = shown.clone();
        changed.actions.as_mut().expect("actions")[0].value = "Bearer new".into();
        restore_redacted(&mut changed, &stored);
        assert_eq!(
            changed.actions.as_ref().expect("actions")[0].value,
            "Bearer new"
        );
        let mut retyped = shown.clone();
        retyped.actions.as_mut().expect("actions")[0].typ = kage_rewrite::ACTION_ADD_HEADER.into();
        restore_redacted(&mut retyped, &stored);
        assert_eq!(
            retyped.actions.as_ref().expect("actions")[0].value,
            "<sensitive>"
        );
        let mut miscount = shown.clone();
        miscount.actions.as_mut().expect("actions")[1].value = "<12 bytes>".into();
        restore_redacted(&mut miscount, &stored);
        assert_eq!(
            miscount.actions.as_ref().expect("actions")[1].value,
            "<12 bytes>"
        );
        // The first action removed: another header at its index never gets its value.
        let mut other = shown.clone();
        other.actions.as_mut().expect("actions")[0].name = "Cookie".into();
        restore_redacted(&mut other, &stored);
        assert_eq!(
            other.actions.as_ref().expect("actions")[0].value,
            "<sensitive>"
        );
        // Not sensitive any more (rewrite.ls would show it), or sent elsewhere: no secret.
        let mut exposed = shown.clone();
        exposed.actions.as_mut().expect("actions")[0].sensitive = false;
        restore_redacted(&mut exposed, &stored);
        assert_eq!(
            exposed.actions.as_ref().expect("actions")[0].value,
            "<sensitive>"
        );
        assert_eq!(placeholder_action(&exposed), Some(0));
        let mut moved = shown;
        moved.matchers.host = "evil.test".into();
        restore_redacted(&mut moved, &stored);
        assert_eq!(
            moved.actions.as_ref().expect("actions")[0].value,
            "<sensitive>"
        );
        assert_eq!(
            placeholder_action(&moved),
            Some(0),
            "rewrite.set refuses it"
        );
    }

    #[test]
    fn empty_strings_set_blank_bodies_and_clear_notes() {
        let r = rule_of(
            &Args::new("rewrite.add", &json!({"name": "x", "set_body": ""})),
            &no_files,
        )
        .expect("set_body");
        let acts = r.actions.as_ref().expect("actions");
        assert_eq!(
            (acts[0].typ.as_str(), acts[0].value.as_str()),
            (kage_rewrite::ACTION_SET_BODY, "")
        );
        let r = rule_of(
            &Args::new("rewrite.add", &json!({"name": "x", "respond_body": ""})),
            &no_files,
        )
        .expect("respond_body");
        assert_eq!(
            r.actions.as_ref().expect("actions")[0].typ,
            kage_rewrite::ACTION_RESPOND
        );
        let base = HookDef {
            id: 1,
            name: "x".into(),
            enabled: true,
            phase: PHASE_REQUEST.into(),
            version: 1,
            source: "fn on_request(req) {}".into(),
            note: "old".into(),
            ..HookDef::default()
        };
        let h = hook_from_args(&Args::new("hook.set", &json!({"note": ""})), Some(base))
            .expect("hook.set");
        assert_eq!(h.note, "");
    }

    #[test]
    fn shortcut_options_build_valid_rules() {
        let v = json!({"name": "x", "phase": "response", "host": "*.ex.com", "status": "2xx",
            "set_header": ["X-A: 1"], "del_header": "Content-Security-Policy",
            "replace": "foo(\\d)", "with": "bar$1", "in": "header:Set-Cookie"});
        let r = rule_of(&Args::new("rewrite.add", &v), &no_files).unwrap();
        assert!(kage_rewrite::validate(&r).is_ok(), "{r:?}");
        let acts = r.actions.as_ref().unwrap();
        assert_eq!(acts.len(), 3);
        assert_eq!(acts[2].typ, kage_rewrite::ACTION_REPLACE_HEADER);
        assert_eq!(acts[2].name, "Set-Cookie");
        assert_eq!(r.matchers.status, vec!["2xx"]);

        let ws = json!({"name": "x", "phase": "ws_message", "direction": "c2s", "scope": "in",
            "replace": "a", "with": "b"});
        let r = rule_of(&Args::new("rewrite.add", &ws), &no_files).unwrap();
        assert_eq!(r.matchers.direction, "c2s");
        assert_eq!(r.matchers.scope, "in");
        assert!(kage_rewrite::validate(&r).is_ok(), "{r:?}");
        let sideways = json!({"name": "x", "phase": "ws_message", "direction": "up",
            "replace": "a", "with": "b"});
        let r = rule_of(&Args::new("rewrite.add", &sideways), &no_files).unwrap();
        assert!(
            kage_rewrite::validate(&r).is_err(),
            "kage-rewrite checks the direction"
        );

        let bad = json!({"name": "x", "replace": "a", "in": "nowhere"});
        assert!(rule_of(&Args::new("rewrite.add", &bad), &no_files).is_err());
        let none = json!({"name": "x"});
        assert!(
            kage_rewrite::validate(&rule_of(&Args::new("rewrite.add", &none), &no_files).unwrap())
                .is_err()
        );
    }

    #[tokio::test]
    async fn hook_test_accepts_empty_ws_message() {
        let td = super::super::http::test_support::TestDaemon::new("hook-test-empty-ws");
        let ex_id = td
            .cx
            .d
            .traffic
            .record_raw(kage_proxy::RawExchange {
                method: "GET".into(),
                url: "wss://target.test/ws".into(),
                status: 101,
                ..kage_proxy::RawExchange::default()
            })
            .expect("record");

        let res = td
            .call(
                "hook.test",
                json!({
                    "from": ex_id,
                    "phase": "ws_message",
                    "source": "fn on_ws_message(req, msg) { if msg.body_text == \"\" { msg.body_text = \"filled\"; } }",
                    "message": "",
                }),
            )
            .await
            .expect("empty ws message accepted");
        assert_eq!(res["changed"], json!(true), "{res}");
        assert_eq!(res["message"], json!("filled"), "{res}");

        let missing = td
            .call(
                "hook.test",
                json!({
                    "from": ex_id,
                    "phase": "ws_message",
                    "source": "fn on_ws_message(req, msg) {}",
                }),
            )
            .await
            .expect_err("missing message");
        assert_eq!(missing.code, "usage");
    }
}

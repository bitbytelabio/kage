//! `kage mcp`: an MCP adapter over stdio on the kaged API the CLI uses.
//!
//! - Tools: the generic six (`session_open`, `session_list`, `session_close`, `exec`, `ref`,
//!   `call`) plus one typed tool per registry function of the chosen namespaces
//!   (`history_ls`, `http_send`, …) with the function's JSON Schema and effect annotations.
//! - Resources: `kage://issues`, `kage://jobs`, `kage://map`, `kage://session` and the
//!   templates `kage://ex/{id}`, `kage://iss/{id}`, `kage://job/{id}`.
//! - Notifications: the session's watch events (held items, oast hits, job progress and
//!   completion, issues…) as `notifications/message`.
//! - Approval: calls that send (or mutate, with `--approve mutates`) are confirmed with the
//!   user through MCP elicitation first.
//!
//! Each MCP client process acts as session key `mcp:<pid>` unless a tool names another session.
//! Requests are served concurrently; server-initiated requests (elicitation) are matched to
//! their responses by id.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kage_rpc::v1::{ExecReq, OpenSessionReq, SessionRef, WatchReq, exec_event};
use kage_rpc::{RpcError, exit};
use kage_script::{Effect, FnDesc};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt as _;

use crate::client::connect;

const PROTOCOL: &str = "2025-06-18";

/// Namespaces (and bare functions) typed by default.
const CORE: &[&str] = &[
    "history", "http", "issue", "job", "scan", "scope", "oast", "export", "import", "audit", "ws",
    "icpt", "diff", "codec",
];

/// Names of the generic tools; a typed tool never shadows one.
const GENERIC: &[&str] = &[
    "session_open",
    "session_list",
    "session_close",
    "exec",
    "ref",
    "call",
];

#[derive(clap::Args)]
pub(crate) struct McpArgs {
    /// Typed tools, one per registry function: core (history, http, issue, job, scan, scope,
    /// oast, export, import, audit, ws, icpt, diff), all, none, or comma-separated namespaces.
    #[arg(long, default_value = "core", env = "KAGE_MCP_TOOLS")]
    tools: String,
    /// Confirm calls with the user (MCP elicitation) before they run: auto (sends, when the
    /// client can prompt), sends, mutates (sends and mutates; `exec` counts as both), none.
    #[arg(long, default_value = "auto", env = "KAGE_MCP_APPROVE")]
    approve: String,
    /// Do not forward watch events as notifications.
    #[arg(long)]
    no_events: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    Auto,
    None,
    Sends,
    Mutates,
}

struct Shared {
    data: PathBuf,
    key: String,
    /// Typed tools: tool name → function.
    typed: HashMap<String, &'static FnDesc>,
    policy: Policy,
    /// The client declared the elicitation capability.
    elicit: AtomicBool,
    out: mpsc::UnboundedSender<Value>,
    pending: Mutex<HashMap<i64, oneshot::Sender<Value>>>,
    next_id: AtomicI64,
    events_started: AtomicBool,
}

fn schema(props: Value, req: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": req})
}

fn generic_tools() -> Vec<Value> {
    let s = schema;
    vec![
        json!({"name": "session_open", "description": "Open a kage session (a lease with its own traffic tag, scope view and persistent exec state). Returns its handle; pass it as `session` to other tools.",
         "inputSchema": s(json!({"name": {"type": "string"}, "parent": {"type": "string", "description": "parent session handle"}, "ro": {"type": "boolean", "description": "read-only session"}}), &[])}),
        json!({"name": "session_list", "description": "Live sessions.", "inputSchema": s(json!({}), &[]), "annotations": {"readOnlyHint": true}}),
        json!({"name": "session_close", "description": "Close a session (held intercept items are forwarded, exec state dropped).",
         "inputSchema": s(json!({"session": {"type": "string"}}), &["session"])}),
        json!({"name": "exec", "description": "Run Rhai against kage's domain API (history, http.send, job, oast, mail, account, passkey, browser, issue…). Variables and fns persist per session. Use `ref` to find functions.",
         "inputSchema": s(json!({"code": {"type": "string"}, "session": {"type": "string"}, "timeout": {"type": "integer", "description": "seconds, ≤ 120"}, "max_ops": {"type": "integer"}}), &["code"]),
         "annotations": {"openWorldHint": true}}),
        json!({"name": "ref", "description": "Search the API reference (functions, types, examples) by intent, e.g. \"send as persona\"; `dump` returns the whole api.md.",
         "inputSchema": s(json!({"query": {"type": "string"}, "dump": {"type": "boolean"}, "limit": {"type": "integer"}}), &[]), "annotations": {"readOnlyHint": true}}),
        json!({"name": "call", "description": "Call one registry function by name with JSON arguments (as `kage call`).",
         "inputSchema": s(json!({"func": {"type": "string"}, "args": {"type": "object"}, "session": {"type": "string"}, "idempotency_key": {"type": "string", "description": "retry-safe: a repeat with the same key and arguments returns the first result"}}), &["func"])}),
    ]
}

/// The typed tools selected by `--tools`.
fn typed_tools(sel: &str) -> HashMap<String, &'static FnDesc> {
    let want: Vec<&str> = match sel.trim() {
        "none" | "" => return HashMap::new(),
        "core" => CORE.to_vec(),
        "all" => Vec::new(),
        s => s
            .split(',')
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .collect(),
    };
    kage_daemon::functions()
        .iter()
        .filter(|d| {
            let ns = d.name.split('.').next().unwrap_or_default();
            want.is_empty() || want.contains(&ns)
        })
        .map(|d| (d.name.replace('.', "_"), d))
        .filter(|(n, _)| !GENERIC.contains(&n.as_str()))
        .collect()
}

/// An elicitation answer approves only when accepted with `approve: true` (a missing or
/// malformed field is a no).
fn approved(r: &Value) -> bool {
    r["action"] == "accept" && r["content"]["approve"] == json!(true)
}

fn typed_json(name: &str, d: &FnDesc) -> Value {
    let mut input = d.json_schema();
    // A function with its own `session` argument (audit.ls) keeps it; the client's session
    // is then the default one.
    if !d.declares("session") {
        input["properties"]["session"] =
            json!({"type": "string", "description": "session handle (default: this MCP client's)"});
    }
    if d.effect != Effect::Reads {
        input["properties"]["idempotency_key"] = json!({"type": "string", "description": "retry-safe: a repeat with the same key and arguments returns the first result"});
    }
    let mut description: String = d.doc.chars().take(1000).collect();
    description.push_str(&format!(" [{}: {}]", d.name, d.effect.as_str()));
    json!({
        "name": name,
        "description": description,
        "inputSchema": input,
        "annotations": {
            "title": d.name,
            "readOnlyHint": d.effect == Effect::Reads,
            "destructiveHint": d.effect == Effect::Mutates,
            "openWorldHint": d.effect == Effect::Sends,
        },
    })
}

fn text(t: impl Into<String>, error: bool) -> Value {
    json!({"content": [{"type": "text", "text": t.into()}], "isError": error})
}

fn err_text(e: &RpcError) -> Value {
    let mut t = format!("error[{}] (exit {}): {}", e.code, e.exit, e.message);
    if !e.hint.is_empty() {
        t.push_str(&format!("\nhint: {}", e.hint));
    }
    text(t, true)
}

impl Shared {
    fn send(&self, v: Value) {
        let _ = self.out.send(v);
    }

    /// Sends a request to the client and waits for its result (or error object).
    async fn request(&self, method: &str, params: Value, timeout: Duration) -> Option<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let res = tokio::time::timeout(timeout, rx)
            .await
            .ok()
            .and_then(Result::ok);
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        res
    }

    fn effective_policy(&self) -> Policy {
        match self.policy {
            Policy::Auto if self.elicit.load(Ordering::Relaxed) => Policy::Sends,
            Policy::Auto => Policy::None,
            p => p,
        }
    }

    /// Asks the user to allow `what` when the policy covers `effect`; `Err` is the refusal text.
    async fn approve(&self, what: &str, effect: Effect) -> Result<(), String> {
        let needed = match self.effective_policy() {
            Policy::None | Policy::Auto => false,
            Policy::Sends => effect == Effect::Sends,
            Policy::Mutates => effect != Effect::Reads,
        };
        if !needed {
            return Ok(());
        }
        if !self.elicit.load(Ordering::Relaxed) {
            return Err(format!(
                "approval required for {what} ({}), but this MCP client cannot prompt (no elicitation capability); restart kage mcp with --approve none to allow it",
                effect.as_str()
            ));
        }
        let res = self
            .request(
                "elicitation/create",
                json!({
                    "message": format!("kage wants to run {what} ({}). Allow?", effect.as_str()),
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"approve": {"type": "boolean", "title": "Allow", "default": true}},
                        "required": ["approve"],
                    },
                }),
                Duration::from_secs(600),
            )
            .await;
        match res {
            Some(r) if approved(&r) => Ok(()),
            Some(r) if r.get("error").is_some() => {
                Err(format!("approval prompt failed: {}", r["error"]))
            }
            Some(_) => Err(format!("the user declined {what}")),
            None => Err(format!("no answer to the approval prompt for {what}")),
        }
    }
}

/// Calls `func` over a fresh connection as `session`.
async fn call_fn(
    sh: &Shared,
    session: String,
    func: &str,
    args: Value,
    idem: Option<&str>,
) -> Result<Value, RpcError> {
    let mut c = connect(&sh.data, session, true).await?;
    c.call_idempotent(func, args, idem.unwrap_or_default().to_owned())
        .await
}

/// Text shown in an approval prompt: whole up to 4000 characters, else cut with a note of
/// how much is hidden.
fn clip(s: &str) -> String {
    const SHOWN: usize = 4000;
    let total = s.chars().count();
    if total <= SHOWN {
        return s.to_owned();
    }
    let head: String = s.chars().take(SHOWN).collect();
    format!("{head}\n… ({} more characters not shown)", total - SHOWN)
}

/// `func` with its arguments, for an approval prompt.
fn call_summary(func: &str, args: &Value) -> String {
    clip(&format!(
        "{func} {}",
        serde_json::to_string_pretty(args).unwrap_or_default()
    ))
}

fn effect_of(func: &str) -> Option<Effect> {
    kage_daemon::functions()
        .iter()
        .find(|d| d.name == func)
        .map(|d| d.effect)
}

async fn tool(sh: &Shared, name: &str, a: &Value) -> Result<Value, RpcError> {
    let session = a["session"]
        .as_str()
        .map_or_else(|| sh.key.clone(), str::to_owned);
    if let Some(d) = sh.typed.get(name) {
        let own_session = d.declares("session");
        let session = if own_session { sh.key.clone() } else { session };
        let mut args = if a.is_object() { a.clone() } else { json!({}) };
        let idem = args.as_object_mut().and_then(|m| {
            if !own_session {
                m.remove("session");
            }
            m.remove("idempotency_key")
                .and_then(|k| k.as_str().map(str::to_owned))
        });
        if let Err(why) = sh.approve(&call_summary(&d.name, &args), d.effect).await {
            return Ok(text(why, true));
        }
        let v = call_fn(sh, session, &d.name, args, idem.as_deref()).await?;
        return Ok(text(
            serde_json::to_string_pretty(&v).unwrap_or_default(),
            false,
        ));
    }
    match name {
        "ref" => {
            if a["dump"].as_bool() == Some(true) {
                return Ok(text(kage_daemon::api_dump(), false));
            }
            let q = a["query"].as_str().unwrap_or_default();
            if q.is_empty() {
                return Ok(text(
                    "pass `query` (what you want to do) or `dump: true`",
                    true,
                ));
            }
            let limit = a["limit"]
                .as_u64()
                .map_or(20, |n| usize::try_from(n).unwrap_or(20));
            Ok(text(kage_daemon::reference(q, limit), false))
        }
        "session_open" => {
            let mut c = connect(&sh.data, session.clone(), true).await?;
            let name = a["name"].as_str().unwrap_or_default().to_owned();
            let parent = a["parent"].as_str().unwrap_or_default().to_owned();
            let ro = a["ro"].as_bool().unwrap_or(false) || crate::client::read_only();
            let explicit = !name.is_empty() || !parent.is_empty() || ro;
            let s = c
                .open_session(OpenSessionReq {
                    key: if explicit { String::new() } else { session },
                    parent,
                    name,
                    ro,
                    reuse: !explicit,
                    ..OpenSessionReq::default()
                })
                .await?;
            Ok(text(
                json!({"session": s.handle, "tag": s.tag, "scope": s.scope}).to_string(),
                false,
            ))
        }
        "session_list" => {
            let mut c = connect(&sh.data, session, true).await?;
            Ok(text(
                c.call("session.ls", json!({})).await?.to_string(),
                false,
            ))
        }
        "session_close" => {
            if crate::client::read_only() {
                return Ok(text(
                    "sessions of a linked project cannot be closed from here",
                    true,
                ));
            }
            let mut c = connect(&sh.data, session.clone(), true).await?;
            let r = c
                .api
                .close_session(SessionRef { session })
                .await
                .map_err(|s| RpcError::from_status(&s))?
                .into_inner();
            Ok(text(json!({"closed": r.closed}).to_string(), !r.closed))
        }
        "call" => {
            let func = a["func"].as_str().unwrap_or_default();
            let args = if a["args"].is_object() {
                a["args"].clone()
            } else {
                json!({})
            };
            // A function this build does not know (a newer daemon) counts as sending.
            let effect = effect_of(func).unwrap_or(Effect::Sends);
            if let Err(why) = sh.approve(&call_summary(func, &args), effect).await {
                return Ok(text(why, true));
            }
            let v = call_fn(sh, session, func, args, a["idempotency_key"].as_str()).await?;
            Ok(text(
                serde_json::to_string_pretty(&v).unwrap_or_default(),
                false,
            ))
        }
        "exec" => {
            let code = a["code"].as_str().unwrap_or_default().to_owned();
            // A script may do anything its session may: it counts as sending.
            if let Err(why) = sh
                .approve(&format!("this script:\n{}", clip(&code)), Effect::Sends)
                .await
            {
                return Ok(text(why, true));
            }
            let mut c = connect(&sh.data, session, true).await?;
            let mut stream = c
                .api
                .exec(ExecReq {
                    // The connection's session: read-only when serving a linked project.
                    session: c.session.clone(),
                    source: code,
                    max_ops: a["max_ops"].as_u64().unwrap_or(0),
                    timeout_secs: a["timeout"]
                        .as_u64()
                        .and_then(|t| u32::try_from(t).ok())
                        .unwrap_or(0),
                    reset: false,
                })
                .await
                .map_err(|s| RpcError::from_status(&s))?
                .into_inner();
            let mut out = String::new();
            while let Some(ev) = stream.next().await {
                match ev.map_err(|s| RpcError::from_status(&s))?.ev {
                    Some(exec_event::Ev::Print(l)) => {
                        out.push_str(&l);
                        out.push('\n');
                    }
                    Some(exec_event::Ev::ResultJson(j)) => {
                        out.push_str(&j);
                        return Ok(text(out, false));
                    }
                    Some(exec_event::Ev::Error(e)) => {
                        out.push_str(&format!(
                            "error[{}] (exit {}): {}",
                            e.code, e.exit, e.message
                        ));
                        if !e.hint.is_empty() {
                            out.push_str(&format!("\nhint: {}", e.hint));
                        }
                        return Ok(text(out, true));
                    }
                    None => {}
                }
            }
            Ok(text(out + "exec stream ended without a result", true))
        }
        other => Ok(text(format!("unknown tool {other}"), true)),
    }
}

fn resources() -> Value {
    json!({"resources": [
        {"uri": "kage://issues", "name": "issues", "description": "Findings, most severe first (issue.ls).", "mimeType": "application/json"},
        {"uri": "kage://jobs", "name": "jobs", "description": "Background jobs, newest first (job.ls).", "mimeType": "application/json"},
        {"uri": "kage://map", "name": "site map", "description": "Hosts and URL templates seen (history.map).", "mimeType": "application/json"},
        {"uri": "kage://session", "name": "session", "description": "This client's session: tag, scope view, settings (session.info).", "mimeType": "application/json"},
    ]})
}

fn resource_templates() -> Value {
    json!({"resourceTemplates": [
        {"uriTemplate": "kage://ex/{id}", "name": "exchange", "description": "One recorded exchange, clipped text view (history.show).", "mimeType": "application/json"},
        {"uriTemplate": "kage://iss/{id}", "name": "issue", "description": "One finding with evidence, CWE and remediation (issue.show).", "mimeType": "application/json"},
        {"uriTemplate": "kage://job/{id}", "name": "job", "description": "One job: state, progress and top anomalies (job.show).", "mimeType": "application/json"},
    ]})
}

/// `resources/read`: the registry call behind a kage:// URI.
fn resource_call(uri: &str) -> Option<(&'static str, Value)> {
    let rest = uri.strip_prefix("kage://")?;
    let (kind, id) = rest.split_once('/').unwrap_or((rest, ""));
    let id = id.trim_end_matches('/');
    Some(match (kind, id.is_empty()) {
        ("issues", true) => ("issue.ls", json!({"limit": 200})),
        ("jobs", true) => ("job.ls", json!({})),
        ("map", true) => ("history.map", json!({})),
        ("session", true) => ("session.info", json!({})),
        ("ex", false) => ("history.show", json!({"id": uri})),
        ("iss", false) => ("issue.show", json!({"id": id})),
        ("job", false) => ("job.show", json!({"job": id})),
        _ => return None,
    })
}

async fn read_resource(sh: &Shared, params: &Value) -> Result<Value, Value> {
    let uri = params["uri"].as_str().unwrap_or_default();
    let (func, args) = resource_call(uri)
        .ok_or_else(|| json!({"code": -32002, "message": format!("unknown resource {uri}")}))?;
    match call_fn(sh, sh.key.clone(), func, args, None).await {
        Ok(v) => Ok(
            json!({"contents": [{"uri": uri, "mimeType": "application/json", "text": serde_json::to_string_pretty(&v).unwrap_or_default()}]}),
        ),
        Err(e) => Err(json!({"code": -32603, "message": format!("{}: {}", e.code, e.message)})),
    }
}

/// Key fragments whose values an MCP notification never carries (a key containing one, in any
/// case, is redacted: `access_token`, `X-Api-Key`, `set-cookie`…).
const SECRET_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "api-key",
    "apikey",
];

/// `name: value` / `name=value` credentials inside free text, the name possibly prefixed
/// (`access_token=`, `client_secret=`, `X-Api-Key:`).
static SECRET_TEXT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)([\w-]*(?:authorization|password|passwd|token|secret|api[_-]?key))(["']?\s*[:=]\s*["']?)(?:(?:bearer|basic|digest)\s+)?[^\s"',;&]+"#,
    )
    .expect("valid regex")
});

/// `Cookie:` / `Set-Cookie:` lines: every pair up to the end of the line.
static COOKIE_TEXT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r#"(?i)\b((?:set-)?cookie)(["']?\s*[:=]\s*)[^\r\n"]+"#).expect("valid regex")
});

/// Replaces credential values in event data: values of keys containing a [`SECRET_KEYS`]
/// fragment (at any depth) become `[redacted]`, and strings go through [`redact_text`].
fn redact_event(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                let key = k.to_ascii_lowercase();
                if SECRET_KEYS.iter().any(|s| key.contains(s)) {
                    *x = json!("[redacted]");
                } else {
                    redact_event(x);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                redact_event(x);
            }
        }
        Value::String(s) => {
            let r = redact_text(s);
            if r != *s {
                *s = r;
            }
        }
        _ => {}
    }
}

/// `text` with `Authorization: …`, `access_token=…`, cookie lines and the like redacted.
fn redact_text(text: &str) -> String {
    let text = COOKIE_TEXT.replace_all(text, "$1$2[redacted]");
    SECRET_TEXT
        .replace_all(&text, "$1$2[redacted]")
        .into_owned()
}

/// Forwards the session's watch events as `notifications/message` until stdin closes.
async fn forward_events(sh: Arc<Shared>) {
    let mut since = 0;
    loop {
        if let Ok(c) = connect(&sh.data, sh.key.clone(), true).await {
            let mut api = c.api.clone();
            if let Ok(resp) = api
                .watch(WatchReq {
                    session: sh.key.clone(),
                    since_seq: since,
                    types: Vec::new(),
                    scope: String::new(),
                    exchanges: false,
                })
                .await
            {
                let mut stream = resp.into_inner();
                while let Some(Ok(ev)) = stream.next().await {
                    if ev.seq > 0 {
                        since = ev.seq;
                    }
                    let mut data: Value = serde_json::from_str(&ev.json).unwrap_or(Value::Null);
                    redact_event(&mut data);
                    let line = redact_text(&ev.line);
                    let level = if matches!(
                        ev.kind.as_str(),
                        "issue" | "held" | "oast" | "scope-blocked"
                    ) {
                        "notice"
                    } else {
                        "info"
                    };
                    sh.send(json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": {"level": level, "logger": "kage", "data": {"kind": ev.kind, "seq": ev.seq, "line": line, "data": data}},
                    }));
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn handle(sh: Arc<Shared>, req: Value) {
    let id = req["id"].clone();
    let method = req["method"].as_str().unwrap_or_default();
    let params = &req["params"];
    let result: Result<Value, Value> = match method {
        "ping" => Ok(json!({})),
        "tools/list" => {
            let mut tools = generic_tools();
            let mut typed: Vec<(&String, &&FnDesc)> = sh.typed.iter().collect();
            typed.sort_by(|a, b| a.0.cmp(b.0));
            tools.extend(typed.into_iter().map(|(n, d)| typed_json(n, d)));
            Ok(json!({"tools": tools}))
        }
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or_default();
            Ok(tool(&sh, name, &params["arguments"])
                .await
                .unwrap_or_else(|e| err_text(&e)))
        }
        "resources/list" => Ok(resources()),
        "resources/templates/list" => Ok(resource_templates()),
        "resources/read" => read_resource(&sh, params).await,
        "logging/setLevel" => Ok(json!({})),
        _ => Err(json!({"code": -32601, "message": format!("method not found: {method}")})),
    };
    sh.send(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
    });
}

/// Serves MCP over stdin/stdout until EOF.
pub(crate) async fn serve(data: PathBuf, args: McpArgs) -> Result<u8, RpcError> {
    let policy = match args.approve.as_str() {
        "auto" => Policy::Auto,
        "none" => Policy::None,
        "sends" => Policy::Sends,
        "mutates" => Policy::Mutates,
        o => {
            return Err(RpcError::new(
                "usage",
                format!("--approve must be auto, none, sends or mutates, got {o:?}"),
                exit::USAGE,
            ));
        }
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(v) = rx.recv().await {
            let mut b = v.to_string().into_bytes();
            b.push(b'\n');
            if out.write_all(&b).await.is_err() || out.flush().await.is_err() {
                break;
            }
        }
    });
    let sh = Arc::new(Shared {
        data,
        key: format!("mcp:{}", std::process::id()),
        typed: typed_tools(&args.tools),
        policy,
        elicit: AtomicBool::new(false),
        out: tx,
        pending: Mutex::new(HashMap::new()),
        next_id: AtomicI64::new(1),
        events_started: AtomicBool::new(args.no_events),
    });
    let mut tasks = tokio::task::JoinSet::new();
    let mut events: Option<tokio::task::JoinHandle<()>> = None;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?
    {
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let method = msg["method"].as_str().map(str::to_owned);
        match (method.as_deref(), msg.get("id")) {
            // A response to one of our requests.
            (None, Some(id)) => {
                if let Some(id) = id.as_i64()
                    && let Some(tx) = sh
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id)
                {
                    let _ = tx.send(
                        msg.get("result")
                            .cloned()
                            .unwrap_or_else(|| json!({"error": msg["error"]})),
                    );
                }
            }
            (Some("initialize"), Some(id)) => {
                let caps = &msg["params"]["capabilities"];
                sh.elicit
                    .store(caps.get("elicitation").is_some(), Ordering::Relaxed);
                sh.send(json!({"jsonrpc": "2.0", "id": id, "result": {
                    "protocolVersion": msg["params"]["protocolVersion"].as_str().unwrap_or(PROTOCOL),
                    "capabilities": {"tools": {"listChanged": false}, "resources": {"subscribe": false, "listChanged": false}, "logging": {}},
                    "serverInfo": {"name": "kage", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": "kage: a Burp Suite for agents. Typed tools cover the core API (history_ls, http_send, issue_ls, job_start, scan_probe…); `ref` finds the rest, `exec` runs Rhai, `call` runs any function. Resources: kage://issues, kage://jobs, kage://map, kage://ex/{id}. Events (held, oast, issue, job-progress, job-done) arrive as log notifications. Handles are kage:// URIs; target data comes fenced as untrusted.",
                }}));
            }
            (Some("notifications/initialized"), None) => {
                if !sh.events_started.swap(true, Ordering::Relaxed) {
                    events = Some(tokio::spawn(forward_events(Arc::clone(&sh))));
                }
            }
            (Some(_), Some(_)) => {
                tasks.spawn(handle(Arc::clone(&sh), msg));
                // Reap finished handlers as we go.
                while tasks.try_join_next().is_some() {}
            }
            // Other notifications need no reply.
            _ => {}
        }
    }
    // End of input: no more events; prompts can no longer be answered (their callers see "no
    // answer"); the calls still running finish and their replies are written.
    if let Some(e) = events {
        e.abort();
    }
    sh.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
    while tasks.join_next().await.is_some() {}
    drop(sh);
    let _ = tokio::time::timeout(Duration::from_secs(5), writer).await;
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_needs_an_explicit_yes() {
        assert!(!approved(&json!({"action": "accept", "content": {}})));
        assert!(!approved(
            &json!({"action": "accept", "content": {"approve": "yes"}})
        ));
        assert!(!approved(
            &json!({"action": "decline", "content": {"approve": true}})
        ));
        assert!(approved(
            &json!({"action": "accept", "content": {"approve": true}})
        ));
    }

    #[test]
    fn a_function_keeps_its_own_session_argument() {
        let d = kage_daemon::functions()
            .iter()
            .find(|d| d.name == "audit.ls")
            .expect("audit.ls");
        let schema = typed_json("audit_ls", d);
        let desc = schema["inputSchema"]["properties"]["session"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(desc.contains("session id, or all"), "{desc}");
    }

    #[test]
    fn notifications_redact_credentials() {
        for (input, secret) in [
            ("Authorization: Bearer sekret1", "sekret1"),
            ("GET /cb?code=1&access_token=sekret2&x=1", "sekret2"),
            ("client_secret=sekret3", "sekret3"),
            ("Cookie: sid=a; auth=sekret4", "sekret4"),
            ("X-Api-Key: sekret5", "sekret5"),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(secret) && out.contains("[redacted]"),
                "{input} → {out}"
            );
        }
        assert_eq!(redact_text("GET /a?q=1"), "GET /a?q=1");
        let mut v = json!({"url": "/x?refresh_token=sekret6", "headers": {"Set-Cookie": "s=sekret7"}, "nested": [{"access_token": "sekret8"}], "n": 1});
        redact_event(&mut v);
        let s = v.to_string();
        assert!(!s.contains("sekret"), "{s}");
        assert_eq!(v["n"], 1);
    }

    #[test]
    fn typed_tools_follow_the_selection_and_keep_schemas() {
        let core = typed_tools("core");
        assert!(core.contains_key("history_ls") && core.contains_key("scan_probe"));
        assert!(!core.contains_key("vault_reveal"));
        assert!(typed_tools("none").is_empty());
        let vault = typed_tools("vault");
        assert!(vault.keys().all(|k| k.starts_with("vault_")) && !vault.is_empty());
        let t = typed_json("history_ls", core["history_ls"]);
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert!(
            t["inputSchema"]["properties"]["host"].is_object()
                && t["inputSchema"]["properties"]["session"].is_object()
        );
        let s = typed_json("scan_probe", core["scan_probe"]);
        assert_eq!(s["annotations"]["openWorldHint"], true);
        assert!(s["inputSchema"]["properties"]["idempotency_key"].is_object());
        assert!(typed_tools("all").len() > core.len());
        assert!(
            !typed_tools("all").contains_key("call"),
            "generic names win"
        );
    }

    #[test]
    fn resource_uris_map_to_functions() {
        assert_eq!(
            resource_call("kage://issues").map(|c| c.0),
            Some("issue.ls")
        );
        assert_eq!(
            resource_call("kage://iss/4").map(|c| c.1),
            Some(json!({"id": "4"}))
        );
        assert_eq!(
            resource_call("kage://ex/1-a/resp").map(|c| c.0),
            Some("history.show")
        );
        assert_eq!(
            resource_call("kage://job/9").map(|c| c.1),
            Some(json!({"job": "9"}))
        );
        assert!(resource_call("kage://nope").is_none());
        assert!(resource_call("http://x").is_none());
    }
}

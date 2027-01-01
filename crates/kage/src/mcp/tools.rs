//! The tools: the generic six and one typed tool per selected registry function.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use kage_rpc::RpcError;
use kage_rpc::v1::{ExecReq, OpenSessionReq, SessionRef, exec_event};
use kage_script::{Effect, FnDesc};
use rmcp::RoleServer;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, CreateTaskResult,
    JsonObject, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use serde_json::{Value, json};
use tokio_stream::StreamExt as _;

use super::approve::{self, Gate};
use super::{Inner, KageMcp};
use crate::client::connect;

/// Functions typed by default (`--tools lean`).
pub(super) const LEAN: &[&str] = &[
    "history.ls",
    "history.show",
    "history.search",
    "http.send",
    "job.start",
    "job.wait",
    "job.rows",
    "job.cancel",
    "issue.add",
    "issue.ls",
    "scope.check",
    "scope.add",
    "oast.new",
    "oast.poll",
];

/// Namespaces (and bare functions) selected by `--tools core`.
pub(super) const CORE: &[&str] = &[
    "history", "http", "issue", "job", "scan", "scope", "oast", "export", "import", "audit", "ws",
    "icpt", "diff", "codec", "rewrite", "hook", "persona", "out",
];

/// Names of the generic tools, in `tools/list` order; a typed tool never shadows one.
pub(super) const GENERIC: &[&str] = &[
    "session_open",
    "session_list",
    "session_close",
    "exec",
    "ref",
    "call",
];

/// Tools whose call starts a job: answered with an MCP task when the client supports them.
const JOB_TOOLS: &[&str] = &["job_start", "job_restart", "job_resume"];

fn object(v: Value) -> Arc<JsonObject> {
    match v {
        Value::Object(m) => Arc::new(m),
        _ => Arc::new(JsonObject::new()),
    }
}

/// A closed argument object: a misspelled argument is refused by the client, not ignored.
fn schema(props: Value, req: &[&str]) -> Arc<JsonObject> {
    object(
        json!({"type": "object", "properties": props, "required": req, "additionalProperties": false}),
    )
}

fn generic(
    name: &'static str,
    title: &str,
    description: &'static str,
    input: Arc<JsonObject>,
    hints: ToolAnnotations,
) -> Tool {
    Tool::new_with_raw(name, Some(Cow::Borrowed(description)), input)
        .with_title(title)
        .with_annotations(hints)
}

fn generic_tools() -> Vec<Tool> {
    let hints = ToolAnnotations::with_title;
    vec![
        generic(
            "session_open",
            "Open session",
            "Open a kage session (a lease with its own traffic tag, scope view and persistent exec state). Returns its handle; pass it as `session` to other tools.",
            schema(
                json!({"name": {"type": "string"}, "parent": {"type": "string", "description": "parent session handle (one this client opened)"}, "ro": {"type": "boolean", "description": "read-only session"}, "session": {"type": "string", "description": "reuse a session this client opened"}}),
                &[],
            ),
            hints("Open session")
                .read_only(false)
                .destructive(false)
                .idempotent(false)
                .open_world(false),
        ),
        generic(
            "session_list",
            "List sessions",
            "Live sessions.",
            schema(json!({"session": {"type": "string"}}), &[]),
            hints("List sessions").read_only(true).idempotent(true),
        ),
        generic(
            "session_close",
            "Close session",
            "Close a session (held intercept items are forwarded, exec state dropped).",
            schema(json!({"session": {"type": "string"}}), &["session"]),
            hints("Close session")
                .read_only(false)
                .destructive(true)
                .idempotent(true)
                .open_world(false),
        ),
        generic(
            "exec",
            "Run Rhai",
            "Run Rhai against kage's domain API (history, http.send, job, oast, mail, account, passkey, browser, issue…). Variables and fns persist per session. Use `ref` to find functions.",
            schema(
                json!({"code": {"type": "string", "description": "Rhai source; its last expression is the result"}, "session": {"type": "string"}, "timeout": {"type": "integer", "description": "seconds, ≤ 120"}, "max_ops": {"type": "integer"}}),
                &["code"],
            ),
            hints("Run Rhai")
                .read_only(false)
                .destructive(true)
                .idempotent(false)
                .open_world(true),
        ),
        generic(
            "ref",
            "API reference",
            "Search the API reference (functions, types, examples) by intent, e.g. \"send as persona\"; `dump` returns the whole api.md.",
            schema(
                json!({"query": {"type": "string"}, "dump": {"type": "boolean"}, "limit": {"type": "integer"}}),
                &[],
            ),
            hints("API reference").read_only(true).idempotent(true),
        ),
        generic(
            "call",
            "Call a function",
            "Call one registry function by name with JSON arguments (as `kage call`).",
            schema(
                json!({"func": {"type": "string", "description": "function name, e.g. authz.matrix"}, "args": {"type": "object", "description": "its parameters and options by name"}, "session": {"type": "string"}, "idempotency_key": {"type": "string", "description": "retry-safe: a repeat with the same key and arguments returns the first result"}}),
                &["func"],
            ),
            hints("Call a function")
                .read_only(false)
                .destructive(true)
                .idempotent(false)
                .open_world(true),
        ),
    ]
}

/// Refuses a `--tools` list naming something that is not a registry namespace.
pub(super) fn check_tools(sel: &str) -> Result<(), RpcError> {
    if matches!(sel.trim(), "none" | "" | "lean" | "core" | "all") {
        return Ok(());
    }
    let mut known: Vec<&str> = kage_daemon::functions()
        .iter()
        .map(|d| d.name.split('.').next().unwrap_or_default())
        .collect();
    known.sort_unstable();
    known.dedup();
    for n in sel.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if !known.contains(&n) {
            return Err(RpcError::new(
                "usage",
                format!("--tools: unknown namespace {n:?}"),
                kage_rpc::exit::USAGE,
            )
            .with_hint(format!("lean, core, all, none or: {}", known.join(", "))));
        }
    }
    Ok(())
}

/// The typed tools selected by `--tools`.
pub(super) fn typed_tools(sel: &str) -> HashMap<String, &'static FnDesc> {
    let want: Vec<&str> = match sel.trim() {
        "none" | "" => return HashMap::new(),
        "lean" => {
            return kage_daemon::functions()
                .iter()
                .filter(|d| LEAN.contains(&d.name.as_str()))
                .map(|d| (d.name.replace('.', "_"), d))
                .filter(|(n, _)| !GENERIC.contains(&n.as_str()))
                .collect();
        }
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

/// The tool of registry function `d`: its JSON Schema with `session` and `idempotency_key`,
/// and annotations from its effect and flags.
pub(super) fn typed_tool(name: &str, d: &FnDesc) -> Tool {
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
    let reads = d.effect == Effect::Reads;
    let mut hints = ToolAnnotations::with_title(d.name.clone())
        .read_only(reads)
        .idempotent(d.idempotent)
        .open_world(d.effect == Effect::Sends);
    if !reads {
        hints = hints.destructive(d.destructive);
    }
    Tool::new_with_raw(
        name.to_owned(),
        Some(Cow::Owned(description)),
        object(input),
    )
    .with_title(d.name.clone())
    .with_annotations(hints)
}

/// Every tool in `tools/list` order: the generic six, then the typed ones by name.
pub(super) fn tool_list(typed: &HashMap<String, &'static FnDesc>) -> Vec<Tool> {
    let mut tools = generic_tools();
    let mut names: Vec<(&String, &&FnDesc)> = typed.iter().collect();
    names.sort_by(|a, b| a.0.cmp(b.0));
    tools.extend(names.into_iter().map(|(n, d)| typed_tool(n, d)));
    tools
}

fn text(t: impl Into<String>, error: bool) -> CallToolResult {
    let content = vec![ContentBlock::text(t)];
    if error {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    }
}

/// A function's result: plain text for `{"text": ...}` objects, compact JSON otherwise, with
/// the object itself attached as `structured_content`.
fn value(v: Value) -> CallToolResult {
    let body = match (v.get("text").and_then(Value::as_str), v.as_object()) {
        (Some(t), Some(o)) if o.len() == 1 => t.to_owned(),
        _ => v.to_string(),
    };
    let mut r = text(body, false);
    if v.is_object() {
        r.structured_content = Some(v);
    }
    r
}

fn err_text(e: &RpcError) -> CallToolResult {
    let mut t = format!("error[{}] (exit {}): {}", e.code, e.exit, e.message);
    if !e.hint.is_empty() {
        t.push_str(&format!("\nhint: {}", e.hint));
    }
    text(t, true)
}

/// Ensures a caller-supplied `session` override does not silently spawn a brand-new unparented
/// writable session bypassing `session_open` approval and `mcp:<pid>`'s budget/scope/reveal rules.
async fn check_session_override(sh: &Inner, session: &str) -> Result<(), RpcError> {
    if sh.owns_session(session) {
        return Ok(());
    }
    let mut c = connect(&sh.data, sh.key.clone(), true).await?;
    let list = c
        .api
        .list_sessions(kage_rpc::v1::Empty {})
        .await
        .map_err(|s| RpcError::from_status(&s))?
        .into_inner();
    let trimmed = session.trim();
    let exists = list
        .sessions
        .iter()
        .any(|s| s.handle == trimmed || s.id == trimmed || s.key == trimmed);
    if !exists {
        return Err(RpcError::new(
            "not_found",
            format!("session {session:?} is not open"),
            kage_rpc::exit::NOT_FOUND,
        )
        .with_hint("open a new session with session_open first, or omit session to use this MCP client's session"));
    }
    Ok(())
}

/// Calls `func` over a fresh connection as `session`.
pub(super) async fn call_fn(
    sh: &Inner,
    session: String,
    func: &str,
    args: Value,
    idem: Option<&str>,
) -> Result<Value, RpcError> {
    check_session_override(sh, &session).await?;
    let mut c = connect(&sh.data, session, true).await?;
    c.call_idempotent(func, args, idem.unwrap_or_default().to_owned())
        .await
}

/// Text shown in an approval prompt: whole up to 4000 characters, else cut with a note of
/// how much is hidden.
pub(super) fn clip(s: &str) -> String {
    const SHOWN: usize = 4000;
    let total = s.chars().count();
    if total <= SHOWN {
        return s.to_owned();
    }
    let head: String = s.chars().take(SHOWN).collect();
    format!("{head}\n… ({} more characters not shown)", total - SHOWN)
}

/// `func` with its arguments, for an approval prompt.
pub(super) fn call_summary(func: &str, args: &Value) -> String {
    clip(&format!(
        "{func} {}",
        serde_json::to_string_pretty(args).unwrap_or_default()
    ))
}

/// The effect of calling `func` with `args` (raised by options like `reveal`); `None` for a
/// function this build does not know.
pub(super) fn effect_of(func: &str, args: &Value) -> Option<Effect> {
    kage_daemon::functions()
        .iter()
        .find(|d| d.name == func)
        .map(|d| d.effect_of(args))
}

/// A typed tool's call: the session it runs as, the function's arguments (without `session`
/// unless the function declares it, and without `idempotency_key`) and the key.
fn typed_call(sh: &Inner, d: &FnDesc, a: &Value) -> (String, Value, Option<String>) {
    let own_session = d.declares("session");
    let session = match a["session"].as_str() {
        Some(s) if !own_session => sh.canonical_session(s),
        _ => sh.key.clone(),
    };
    let mut args = if a.is_object() { a.clone() } else { json!({}) };
    let idem = args.as_object_mut().and_then(|m| {
        if !own_session {
            m.remove("session");
        }
        m.remove("idempotency_key")
            .and_then(|k| k.as_str().map(str::to_owned))
    });
    (session, args, idem)
}

/// A prompt naming the session a call runs as when it is not this client's own.
fn as_session(sh: &Inner, session: &str, what: String) -> String {
    if session == sh.key {
        what
    } else {
        format!("{what}\n(as session {session})")
    }
}

/// A call acting as a session this client did not open runs with that session's budget,
/// scope and reveal settings: it counts as sending and is always asked (see `approve::gate`).
fn session_effect(sh: &Inner, session: &str, effect: Effect) -> Effect {
    if sh.owns_session(session) {
        effect
    } else {
        Effect::Sends
    }
}

/// The string argument `name` of a generic tool. Without it the daemon would run an empty
/// script or look for a function with no name.
fn required<'a>(a: &'a Value, name: &str, what: &str) -> Result<&'a str, RpcError> {
    a[name].as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
        RpcError::new(
            "usage",
            format!("missing argument `{name}`: {what}"),
            kage_rpc::exit::USAGE,
        )
    })
}

/// The `args` of the `call` tool: an object, or one some clients send as JSON text.
fn call_args(a: &Value) -> Result<Value, RpcError> {
    let args = match &a["args"] {
        Value::Null => return Ok(json!({})),
        Value::String(s) if s.trim().is_empty() => return Ok(json!({})),
        Value::String(s) => serde_json::from_str(s).unwrap_or(Value::Null),
        v => v.clone(),
    };
    if args.is_object() {
        Ok(args)
    } else {
        Err(RpcError::new(
            "usage",
            "`args` must be a JSON object",
            kage_rpc::exit::USAGE,
        ))
    }
}

/// What a call needs approved: its prompt text, effect, and whether it acts as another
/// client's session; `None` for tools that only read their own session.
fn approval_of(sh: &Inner, name: &str, a: &Value) -> Option<(String, Effect, bool)> {
    if let Some(d) = sh.typed.get(name) {
        let (session, args, _) = typed_call(sh, d, a);
        let eff = session_effect(sh, &session, d.effect_of(&args));
        let cross = !sh.owns_session(&session);
        return Some((
            as_session(sh, &session, call_summary(&d.name, &args)),
            eff,
            cross,
        ));
    }
    let session = &a["session"]
        .as_str()
        .map_or_else(|| sh.key.clone(), |s| sh.canonical_session(s));
    let cross = !sh.owns_session(session);
    match name {
        "call" => {
            let func = a["func"].as_str().unwrap_or_default();
            // Malformed arguments are shown as given; the call then refuses them.
            let args = call_args(a).unwrap_or_else(|_| a["args"].clone());
            // A function this build does not know (a newer daemon) counts as sending.
            let eff = session_effect(sh, session, effect_of(func, &args).unwrap_or(Effect::Sends));
            Some((
                as_session(sh, session, call_summary(func, &args)),
                eff,
                cross,
            ))
        }
        // A script may do anything its session may: it counts as sending.
        "exec" => Some((
            as_session(
                sh,
                session,
                format!(
                    "this script:\n{}",
                    clip(a["code"].as_str().unwrap_or_default())
                ),
            ),
            Effect::Sends,
            cross,
        )),
        // Opens a child of this client's session (or of a session it opened).
        "session_open" => Some((call_summary("session_open", a), Effect::Mutates, false)),
        // Closing forwards the intercept items the session holds, like icpt.fwd.
        "session_close" => Some((
            format!("session_close {session} (forwards the intercept items it holds)"),
            Effect::Sends,
            cross,
        )),
        "session_list" if cross => Some((
            as_session(sh, session, "session_list".to_owned()),
            Effect::Sends,
            true,
        )),
        _ => None,
    }
}

/// `tools/call`: the approval gate, the call, and a task for a started job.
pub(super) async fn call(
    s: &KageMcp,
    request: CallToolRequestParams,
    ctx: &RequestContext<RoleServer>,
) -> CallToolResponse {
    let sh = &s.0;
    let name = request.name.to_string();
    let a = Value::Object(request.arguments.clone().unwrap_or_default());
    if let Some((what, effect, cross)) = approval_of(sh, &name, &a) {
        match approve::gate(sh, &request, ctx, &what, effect, cross).await {
            Gate::Go => {}
            Gate::Refuse(why) => return text(why, true).into(),
            Gate::Ask(r) => return CallToolResponse::InputRequired(r),
        }
    }
    let result = run(sh, &name, &a, ctx).await;
    let result = match result {
        Ok(r) => r,
        Err(e) => return err_text(&e).into(),
    };
    if JOB_TOOLS.contains(&name.as_str())
        && result.is_error != Some(true)
        && ctx
            .client_capabilities()
            .is_some_and(|c| c.supports_tasks())
        && let Some(id) = result
            .structured_content
            .as_ref()
            .and_then(|v| v["job"].as_str())
            .and_then(|h| h.rsplit('/').next())
            .and_then(|n| n.parse::<i64>().ok())
    {
        return CallToolResponse::Task(CreateTaskResult::new(super::tasks::started(id)));
    }
    result.into()
}

/// Runs tool `name`; `Err` is a kage error shown as the tool's error text.
async fn run(
    sh: &Inner,
    name: &str,
    a: &Value,
    ctx: &RequestContext<RoleServer>,
) -> Result<CallToolResult, RpcError> {
    let session = a["session"]
        .as_str()
        .map_or_else(|| sh.key.clone(), |s| sh.canonical_session(s));
    if let Some(d) = sh.typed.get(name) {
        let (session, args, idem) = typed_call(sh, d, a);
        return Ok(value(
            call_fn(sh, session, &d.name, args, idem.as_deref()).await?,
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
            // Only sessions this client opened can be reused or parented: adopting another
            // client's session would escape this client's budget, scope and reveal rules.
            let not_owned = |what: &str, s: &str| {
                RpcError::new(
                    "denied",
                    format!("{what} {s:?} was not opened by this MCP client"),
                    kage_rpc::exit::USAGE,
                )
                .with_hint("pass `session` on each call instead (every such call is approved)")
            };
            if !sh.owns_session(&session) {
                return Err(not_owned("session", &session));
            }
            let name = a["name"].as_str().unwrap_or_default().to_owned();
            let req_ro = a["ro"].as_bool().unwrap_or(false);
            let parent = match a["parent"].as_str().filter(|p| !p.trim().is_empty()) {
                Some(p) if !sh.owns_session(p) => return Err(not_owned("parent", p)),
                Some(p) => Some(sh.canonical_session(p)),
                None => None,
            };
            let explicit = !name.is_empty() || parent.is_some() || req_ro;
            let read_only = crate::client::read_only();
            let ro = req_ro || read_only;
            let mut c = connect(&sh.data, session.clone(), true).await?;
            // By default a new session is a child of the one this call runs as, opened first
            // when this is the client's first call (read-only: the view `connect` opened).
            let parent = match parent {
                Some(p) => p,
                None if !explicit => String::new(),
                None if read_only => c.session.clone(),
                None => {
                    c.open_session(OpenSessionReq {
                        key: session.clone(),
                        reuse: true,
                        ..OpenSessionReq::default()
                    })
                    .await?
                    .handle
                }
            };
            let req = open_session_req(session, &c.session, name, parent, explicit, ro, read_only);
            let s = c.open_session(req).await?;
            sh.record_owned_session(&s.handle, &s.id);
            Ok(text(
                json!({"session": s.handle, "tag": s.tag, "scope": s.scope}).to_string(),
                false,
            ))
        }
        "session_list" => {
            check_session_override(sh, &session).await?;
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
            check_session_override(sh, &session).await?;
            let mut c = connect(&sh.data, session.clone(), true).await?;
            let r = c
                .api
                .close_session(SessionRef {
                    session: session.clone(),
                })
                .await
                .map_err(|s| RpcError::from_status(&s))?
                .into_inner();
            if r.closed && session != sh.key {
                sh.forget_owned_session(&session);
            }
            Ok(text(json!({"closed": r.closed}).to_string(), !r.closed))
        }
        "call" => {
            let func = required(a, "func", "a function name, e.g. history.ls")?;
            let args = call_args(a)?;
            let v = call_fn(sh, session, func, args, a["idempotency_key"].as_str()).await?;
            Ok(value(v))
        }
        "exec" => {
            let code = required(a, "code", "the Rhai source")?.to_owned();
            tokio::select! {
                r = exec(sh, session, code, a) => r,
                () = ctx.ct.cancelled() => Ok(text("cancelled", true)),
            }
        }
        other => Ok(text(format!("unknown tool {other}"), true)),
    }
}

fn open_session_req(
    session: String,
    conn_session: &str,
    name: String,
    parent: String,
    explicit: bool,
    ro: bool,
    read_only: bool,
) -> OpenSessionReq {
    if !explicit && read_only {
        return OpenSessionReq {
            key: conn_session.to_owned(),
            ro: true,
            reuse: true,
            ..OpenSessionReq::default()
        };
    }
    OpenSessionReq {
        key: if explicit { String::new() } else { session },
        // A new session is always a child: it inherits the parent's settings and
        // spends from its budget.
        parent,
        name,
        ro,
        reuse: !explicit,
        ..OpenSessionReq::default()
    }
}

async fn exec(
    sh: &Inner,
    session: String,
    code: String,
    a: &Value,
) -> Result<CallToolResult, RpcError> {
    check_session_override(sh, &session).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn hints(t: &Tool) -> &ToolAnnotations {
        t.annotations.as_ref().expect("annotations")
    }

    fn schema_of(t: &Tool) -> Value {
        Value::Object((*t.input_schema).clone())
    }

    #[test]
    fn session_tools_ask_first() {
        let sh = Inner::for_tests(super::super::Policy::Mutates);
        let effect = |name: &str, a: Value| approval_of(&sh, name, &a).map(|(_, e, _)| e);
        assert_eq!(
            effect("session_open", json!({"name": "sub"})),
            Some(Effect::Mutates)
        );
        assert_eq!(effect("session_close", json!({})), Some(Effect::Sends));
        assert_eq!(effect("session_list", json!({})), None);
        let (what, eff, cross) = approval_of(
            &sh,
            "call",
            &json!({"func": "history.ls", "session": "kage://s/other"}),
        )
        .expect("call");
        assert!(what.contains("kage://s/other"), "{what}");
        assert_eq!(
            (eff, cross),
            (Effect::Sends, true),
            "another session's read is asked"
        );
        let (_, eff, cross) =
            approval_of(&sh, "call", &json!({"func": "history.ls"})).expect("call");
        assert_eq!((eff, cross), (Effect::Reads, false));
        assert_eq!(
            approval_of(&sh, "session_close", &json!({"session": "kage://s/other"}))
                .map(|(_, _, c)| c),
            Some(true)
        );
        sh.record_owned_session("kage://s/ab12", "ab12");
        assert!(sh.owns_session("ab12"));
        // A bare id reaches the daemon as the handle: closed, it is refused, not recreated.
        assert_eq!(sh.canonical_session("ab12"), "kage://s/ab12");
        assert_eq!(sh.canonical_session("zz99"), "zz99");
        sh.forget_owned_session("kage://s/ab12");
        assert!(!sh.owns_session("ab12") && !sh.owns_session("kage://s/ab12"));
    }

    #[test]
    fn a_function_keeps_its_own_session_argument() {
        let d = kage_daemon::functions()
            .iter()
            .find(|d| d.name == "audit.ls")
            .expect("audit.ls");
        let schema = schema_of(&typed_tool("audit_ls", d));
        let desc = schema["properties"]["session"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(desc.contains("session id or \"all\""), "{desc}");
    }

    #[test]
    fn call_reads_arguments_sent_as_text_and_drops_none() {
        let want = json!({"limit": 1});
        assert_eq!(call_args(&json!({"args": {"limit": 1}})).unwrap(), want);
        assert_eq!(call_args(&json!({"args": "{\"limit\":1}"})).unwrap(), want);
        for none in [json!({}), json!({"args": null}), json!({"args": ""})] {
            assert_eq!(call_args(&none).unwrap(), json!({}));
        }
        for bad in [json!({"args": [1]}), json!({"args": "limit=1"})] {
            assert_eq!(call_args(&bad).unwrap_err().code, "usage", "{bad}");
        }
    }

    #[test]
    fn a_generic_tool_names_its_missing_argument() {
        let e = required(&json!({"script": "1"}), "code", "the Rhai source").unwrap_err();
        assert!(e.message.contains("`code`"), "{e:?}");
        assert_eq!(required(&json!({"code": "1"}), "code", "").unwrap(), "1");
    }

    #[test]
    fn tools_selection_is_checked() {
        assert!(check_tools("history,nope").is_err());
        for ok in ["lean", "core", "all", "history,diff"] {
            assert!(check_tools(ok).is_ok(), "{ok}");
        }
        assert!(typed_tools("core").contains_key("rewrite_test"));
    }

    #[test]
    fn lean_tools_and_compact_results() {
        let lean = typed_tools("lean");
        assert_eq!(lean.len(), LEAN.len(), "every lean function exists");
        for name in [
            "history_ls",
            "history_show",
            "history_search",
            "http_send",
            "job_start",
            "job_wait",
            "job_rows",
            "job_cancel",
            "issue_add",
            "issue_ls",
            "scope_check",
            "scope_add",
            "oast_new",
            "oast_poll",
        ] {
            assert!(lean.contains_key(name), "missing {name}");
        }
        assert!(!lean.contains_key("rewrite_test"));

        let compact = value(json!({"items": [{"a": 1, "b": 2}]}));
        let txt = compact.content[0].as_text().expect("text content");
        assert!(
            !txt.text.contains('\n'),
            "expected compact JSON: {}",
            txt.text
        );

        let plain = value(json!({"text": "hello\nworld"}));
        assert_eq!(
            plain.content[0].as_text().expect("text content").text,
            "hello\nworld"
        );
        assert_eq!(
            plain.structured_content,
            Some(json!({"text": "hello\nworld"}))
        );
    }

    #[test]
    fn typed_tools_follow_the_selection_and_keep_schemas() {
        let core = typed_tools("core");
        assert!(core.contains_key("history_ls") && core.contains_key("scan_probe"));
        assert!(!core.contains_key("vault_reveal"));
        assert!(typed_tools("none").is_empty());
        let vault = typed_tools("vault");
        assert!(vault.keys().all(|k| k.starts_with("vault_")) && !vault.is_empty());
        let t = typed_tool("history_ls", core["history_ls"]);
        assert_eq!(hints(&t).read_only_hint, Some(true));
        let s = schema_of(&t);
        assert!(s["properties"]["host"].is_object() && s["properties"]["session"].is_object());
        let p = typed_tool("scan_probe", core["scan_probe"]);
        assert_eq!(hints(&p).open_world_hint, Some(true));
        assert!(schema_of(&p)["properties"]["idempotency_key"].is_object());
        assert!(typed_tools("all").len() > core.len());
        assert!(
            !typed_tools("all").contains_key("call"),
            "generic names win"
        );
    }

    #[test]
    fn tools_carry_annotations() {
        let all = typed_tools("all");
        let list = tool_list(&all);
        let names: Vec<&str> = list.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(names[..6], *GENERIC, "generic tools come first, in order");
        let mut typed = names[6..].to_vec();
        typed.sort_unstable();
        assert_eq!(typed, names[6..], "typed tools sorted by name");
        let find = |n: &str| list.iter().find(|t| t.name == n).expect(n);
        let h = hints(find("history_ls"));
        assert_eq!((h.read_only_hint, h.destructive_hint), (Some(true), None));
        let rm = hints(find("persona_rm"));
        assert_eq!(
            (rm.read_only_hint, rm.destructive_hint, rm.idempotent_hint),
            (Some(false), Some(true), Some(true))
        );
        let send = hints(find("http_send"));
        assert_eq!(
            (
                send.read_only_hint,
                send.open_world_hint,
                send.destructive_hint
            ),
            (Some(false), Some(true), Some(false))
        );
        let close = hints(find("session_close"));
        assert_eq!(close.destructive_hint, Some(true));
        assert_eq!(find("history_ls").title.as_deref(), Some("history.ls"));
    }

    #[test]
    fn read_only_implicit_session_open_reuses_conn_session() {
        // Under `--project` (read_only=true), `session_open {}` or `session_open {"session": ...}`
        // reuses `c.session` directly without spawning a new child session.
        let req = open_session_req(
            "mcp:123".to_owned(),
            "kage://s/ro1",
            String::new(),
            String::new(),
            false,
            true,
            true,
        );
        assert_eq!(req.key, "kage://s/ro1");
        assert!(req.ro);
        assert!(req.reuse);
        assert!(req.parent.is_empty());

        // Explicit `session_open {"name": "sub"}` under `--project` opens a ro child of `c.session`.
        let req = open_session_req(
            "mcp:123".to_owned(),
            "kage://s/ro1",
            "sub".to_owned(),
            "kage://s/ro1".to_owned(),
            true,
            true,
            true,
        );
        assert!(req.key.is_empty());
        assert_eq!(req.parent, "kage://s/ro1");
        assert_eq!(req.name, "sub");
        assert!(req.ro);
        assert!(!req.reuse);

        // Normal (non-read-only) `session_open {}` reuses `session` directly.
        let req = open_session_req(
            "mcp:123".to_owned(),
            "mcp:123",
            String::new(),
            String::new(),
            false,
            false,
            false,
        );
        assert_eq!(req.key, "mcp:123");
        assert!(!req.ro);
        assert!(req.reuse);
    }
}

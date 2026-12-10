//! `kage mcp`: an optional MCP adapter over stdio in the shape of the IDA MCP server: six tools
//! (`session_open`, `session_list`, `session_close`, `exec`, `ref`, `call`) over the same
//! kaged API the CLI uses. Each MCP client process acts as session key `mcp:<pid>` unless a
//! tool names another session.

use std::path::{Path, PathBuf};

use kage_rpc::v1::{ExecReq, OpenSessionReq, SessionRef, exec_event};
use kage_rpc::{RpcError, exit};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio_stream::StreamExt as _;

use crate::client::connect;

const PROTOCOL: &str = "2025-06-18";

fn tools() -> Value {
    let s = |props: Value, req: &[&str]| json!({"type": "object", "properties": props, "required": req});
    json!([
        {"name": "session_open", "description": "Open a kage session (a lease with its own traffic tag, scope view and persistent exec state). Returns its handle; pass it as `session` to other tools.",
         "inputSchema": s(json!({"name": {"type": "string"}, "parent": {"type": "string", "description": "parent session handle"}, "ro": {"type": "boolean", "description": "read-only session"}}), &[])},
        {"name": "session_list", "description": "Live sessions.", "inputSchema": s(json!({}), &[])},
        {"name": "session_close", "description": "Close a session (held intercept items are forwarded, exec state dropped).",
         "inputSchema": s(json!({"session": {"type": "string"}}), &["session"])},
        {"name": "exec", "description": "Run Rhai against kage's domain API (history, http.send, job, oast, mail, account, passkey, browser, issue…). Variables and fns persist per session. Use `ref` to find functions.",
         "inputSchema": s(json!({"code": {"type": "string"}, "session": {"type": "string"}, "timeout": {"type": "integer", "description": "seconds, ≤ 120"}, "max_ops": {"type": "integer"}}), &["code"])},
        {"name": "ref", "description": "Search the API reference (functions, types, examples) by intent, e.g. \"send as persona\"; `dump` returns the whole api.md.",
         "inputSchema": s(json!({"query": {"type": "string"}, "dump": {"type": "boolean"}, "limit": {"type": "integer"}}), &[])},
        {"name": "call", "description": "Call one registry function by name with JSON arguments (as `kage call`).",
         "inputSchema": s(json!({"func": {"type": "string"}, "args": {"type": "object"}, "session": {"type": "string"}}), &["func"])},
    ])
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

async fn tool(data: &Path, key: &str, name: &str, a: &Value) -> Result<Value, RpcError> {
    let session = a["session"]
        .as_str()
        .map_or_else(|| key.to_owned(), str::to_owned);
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
            let mut c = connect(data, session.clone(), true).await?;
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
            let mut c = connect(data, session, true).await?;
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
            let mut c = connect(data, session.clone(), true).await?;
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
            let mut c = connect(data, session, true).await?;
            let v = c.call(func, args).await?;
            Ok(text(
                serde_json::to_string_pretty(&v).unwrap_or_default(),
                false,
            ))
        }
        "exec" => {
            let code = a["code"].as_str().unwrap_or_default().to_owned();
            let mut c = connect(data, session, true).await?;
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

/// Serves MCP over stdin/stdout until EOF.
pub(crate) async fn serve(data: PathBuf) -> Result<u8, RpcError> {
    let key = format!("mcp:{}", std::process::id());
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?
    {
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = req.get("id").cloned() else {
            continue;
        }; // notifications need no reply
        let method = req["method"].as_str().unwrap_or_default();
        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": req["params"]["protocolVersion"].as_str().unwrap_or(PROTOCOL),
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "kage", "version": env!("CARGO_PKG_VERSION")},
                "instructions": "kage: a Burp Suite for agents. Start with `ref` to find functions, then `exec` Rhai or `call` one function. Handles are kage:// URIs; target data comes fenced as untrusted.",
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tools()})),
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or_default();
                let args = req["params"]["arguments"].clone();
                Ok(tool(&data, &key, name, &args)
                    .await
                    .unwrap_or_else(|e| err_text(&e)))
            }
            _ => Err(json!({"code": -32601, "message": format!("method not found: {method}")})),
        };
        let reply = match result {
            Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
            Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
        };
        let mut b = reply.to_string().into_bytes();
        b.push(b'\n');
        out.write_all(&b)
            .await
            .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?;
        out.flush()
            .await
            .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?;
    }
    Ok(exit::OK)
}

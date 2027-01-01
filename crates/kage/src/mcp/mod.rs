//! `kage mcp`: an MCP server over stdio (the `rmcp` SDK) on the kaged API the CLI uses.
//!
//! - Protocol: MCP 2026-07-28 (`server/discover`, per-request `_meta`, multi round-trip
//!   requests, `subscriptions/listen`, the tasks extension) and the 2025 revisions through
//!   `initialize`.
//! - Tools: the generic six (`session_open`, `session_list`, `session_close`, `exec`, `ref`,
//!   `call`) plus one typed tool per registry function of the chosen namespaces
//!   (`history_ls`, `http_send`, …) with the function's JSON Schema and annotations
//!   (read-only, destructive, idempotent, open-world).
//! - Resources: `kage://events`, `kage://issues`, `kage://jobs`, `kage://map`,
//!   `kage://session` and the templates `kage://ex/{id}`, `kage://iss/{id}`, `kage://job/{id}`;
//!   subscribable for change notifications.
//! - Notifications: legacy clients get the session's watch events as log messages.
//! - Approval: calls that send (or mutate, with `--approve mutates`) are confirmed with the
//!   user through elicitation first (an `input_required` round trip on 2026-07-28).
//! - Tasks: `job_start`, `job_restart` and `job_resume` answer with an MCP task when the
//!   client supports them.
//!
//! Each MCP client process acts as session key `mcp:<pid>` unless a tool names another session.

mod approve;
mod events;
mod resources;
mod tasks;
mod tools;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use kage_rpc::{RpcError, exit};
use kage_script::FnDesc;
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CancelTaskParams, GetTaskParams,
    GetTaskResult, Implementation, ListResourceTemplatesResult, ListResourcesResult,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams,
    ReadResourceResponse, ServerCapabilities, ServerConfig, SubscribeRequestParams,
    SubscriptionFilter, Tool, UnsubscribeRequestParams,
};
use rmcp::service::{NotificationContext, RequestContext, SubscriptionContext};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, ServiceExt as _};

/// Cache lifetime of the tool and resource lists: they only change with a new `kage mcp`.
const LIST_TTL_MS: u64 = 3_600_000;

const INSTRUCTIONS: &str = "kage: a Burp Suite for agents. Default typed tools (`--tools lean`) cover history_{ls,show,search}, http_send, job_{start,wait,rows,cancel}, issue_{add,ls}, scope_{check,add} and oast_{new,poll}; `--tools core|all` exposes more. `ref` finds the rest, `exec` runs Rhai, `call` runs any function: `daemon.status` (proxy address, CA file, data directory), `persona.set` then `authz.matrix` (compare users), `issue.report`. Your own tools are recorded once a shell ran `eval \"$(kage --data DIR env)\"`. Resources: kage://issues, kage://jobs, kage://map, kage://ex/{id}, kage://out/{id} (spilled exec results), kage://events. Events (held, oast, issue, job-progress, job-done) arrive as log notifications. Handles are kage:// URIs; target data comes fenced as untrusted. Subscribe to kage://events (or kage://jobs, kage://job/{id}) for change notifications; job_start/job_resume return MCP tasks when the client supports them.";

#[derive(clap::Args)]
pub(crate) struct McpArgs {
    /// Typed tools, one per registry function: lean (default: 14 core tools), core (history,
    /// http, issue, job, scan, scope, oast, export, import, audit, ws, icpt, diff, codec,
    /// rewrite, hook, persona, out), all, none, or comma-separated namespaces.
    #[arg(long, default_value = "lean", env = "KAGE_MCP_TOOLS")]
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

struct Inner {
    data: PathBuf,
    /// The session key of this client: `mcp:<pid>`.
    key: String,
    /// Typed tools: tool name → function.
    typed: HashMap<String, &'static FnDesc>,
    /// Every tool, in `tools/list` order.
    tools: Vec<Tool>,
    policy: Policy,
    no_events: bool,
    /// Approval prompts waiting for an `input_required` retry, by nonce.
    approvals: Mutex<HashMap<String, approve::Pending>>,
    events_started: AtomicBool,
    /// URIs a legacy client subscribed to with `resources/subscribe`.
    legacy_subs: Mutex<HashSet<String>>,
    /// Sessions opened via `session_open` by this MCP server (allowed without re-validating).
    owned_sessions: Mutex<HashSet<String>>,
    /// Minimum `LoggingLevel` rank set via `logging/setLevel` (default `0` = Debug).
    min_log_level: AtomicU8,
}

#[allow(deprecated)]
pub(super) fn log_level_rank(level: rmcp::model::LoggingLevel) -> u8 {
    use rmcp::model::LoggingLevel;
    match level {
        LoggingLevel::Debug => 0,
        LoggingLevel::Info => 1,
        LoggingLevel::Notice => 2,
        LoggingLevel::Warning => 3,
        LoggingLevel::Error => 4,
        LoggingLevel::Critical => 5,
        LoggingLevel::Alert => 6,
        LoggingLevel::Emergency => 7,
    }
}

impl Inner {
    #[allow(deprecated)]
    pub(super) fn should_log(&self, lvl: rmcp::model::LoggingLevel) -> bool {
        log_level_rank(lvl) >= self.min_log_level.load(Ordering::Relaxed)
    }
    fn owns_session(&self, s: &str) -> bool {
        let s = self.canonical_session(s);
        s == self.key
            || self
                .owned_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&s)
    }

    /// `s` as the daemon must see it: an owned session's bare id becomes its handle, so a
    /// closed one is refused instead of reopened as a new unparented session.
    fn canonical_session(&self, s: &str) -> String {
        let s = s.trim();
        if s.contains("://") || s.starts_with("mcp:") {
            return s.to_owned();
        }
        let handle = format!("kage://s/{s}");
        if self
            .owned_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&handle)
        {
            handle
        } else {
            s.to_owned()
        }
    }

    /// Forgets a closed session: a later call naming it must not reopen it as owned.
    fn forget_owned_session(&self, r: &str) {
        let r = r.trim();
        let id = r.strip_prefix("kage://s/").unwrap_or(r);
        let mut owned = self
            .owned_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        owned.remove(r);
        owned.remove(id);
        owned.remove(&format!("kage://s/{id}"));
    }

    /// Remembers a session this client opened, by handle (its bare id resolves to it).
    fn record_owned_session(&self, handle: &str, id: &str) {
        let key = if handle.is_empty() {
            format!("kage://s/{id}")
        } else {
            handle.to_owned()
        };
        self.owned_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key);
    }
}

#[cfg(test)]
impl Inner {
    /// A server state for unit tests: no tools, no events.
    fn for_tests(policy: Policy) -> Self {
        Self {
            data: PathBuf::new(),
            key: "mcp:test".to_owned(),
            typed: HashMap::new(),
            tools: Vec::new(),
            policy,
            no_events: true,
            approvals: Mutex::new(HashMap::new()),
            events_started: AtomicBool::new(false),
            legacy_subs: Mutex::new(HashSet::new()),
            owned_sessions: Mutex::new(HashSet::new()),
            min_log_level: AtomicU8::new(0),
        }
    }
}

/// The MCP server: cheap to clone, one per stdio connection.
#[derive(Clone)]
pub(crate) struct KageMcp(Arc<Inner>);

impl KageMcp {
    fn new(data: PathBuf, args: &McpArgs) -> Result<Self, RpcError> {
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
        let typed = tools::typed_tools(&args.tools);
        Ok(Self(Arc::new(Inner {
            data,
            key: format!("mcp:{}", std::process::id()),
            tools: tools::tool_list(&typed),
            typed,
            policy,
            no_events: args.no_events,
            approvals: Mutex::new(HashMap::new()),
            events_started: AtomicBool::new(false),
            legacy_subs: Mutex::new(HashSet::new()),
            owned_sessions: Mutex::new(HashSet::new()),
            min_log_level: AtomicU8::new(0),
        })))
    }
}

impl ServerHandler for KageMcp {
    fn get_info(&self) -> ServerConfig {
        #[allow(deprecated)]
        let capabilities = ServerCapabilities::builder()
            .enable_logging()
            .enable_resources()
            .enable_resources_subscribe()
            .enable_tools()
            .enable_tasks()
            .build();
        ServerConfig::new(capabilities)
            .with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE)
            .with_server_info(Implementation::new("kage", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    #[allow(deprecated)]
    async fn set_level(
        &self,
        request: rmcp::model::SetLevelRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.0
            .min_log_level
            .store(log_level_rank(request.level), Ordering::Relaxed);
        Ok(())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(self.0.tools.clone())
            .with_ttl_ms(LIST_TTL_MS)
            .with_cache_scope(CacheScope::Private))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        Ok(tools::call(self, request, &context).await)
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult::with_all_items(resources::list())
            .with_ttl_ms(LIST_TTL_MS)
            .with_cache_scope(CacheScope::Private))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        Ok(
            ListResourceTemplatesResult::with_all_items(resources::templates())
                .with_ttl_ms(LIST_TTL_MS)
                .with_cache_scope(CacheScope::Private),
        )
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        resources::read(&self.0, &request.uri)
            .await
            .map(ReadResourceResponse::Complete)
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(events::accepted(requested))
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        events::listen(&self.0, context).await
    }

    #[allow(deprecated)]
    async fn subscribe(
        &self,
        request: SubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        if !events::subscribable(&request.uri) {
            return Err(McpError::resource_not_found(
                format!("{} cannot be subscribed to", request.uri),
                None,
            ));
        }
        self.0
            .legacy_subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(request.uri);
        Ok(())
    }

    #[allow(deprecated)]
    async fn unsubscribe(
        &self,
        request: UnsubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.0
            .legacy_subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&request.uri);
        Ok(())
    }

    async fn on_initialized(&self, context: NotificationContext<RoleServer>) {
        if !self.0.no_events && !self.0.events_started.swap(true, Ordering::Relaxed) {
            tokio::spawn(events::forward_events(Arc::clone(&self.0), context.peer));
        }
    }

    async fn get_task(
        &self,
        request: GetTaskParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, McpError> {
        tasks::get(&self.0, &request.task_id).await
    }

    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        tasks::cancel(&self.0, &request.task_id, &context).await
    }
}

/// Serves MCP over stdin/stdout until the client hangs up.
pub(crate) async fn serve(data: PathBuf, args: McpArgs) -> Result<u8, RpcError> {
    tools::check_tools(&args.tools)?;
    let io = |e: &dyn std::fmt::Display| RpcError::new("io", e.to_string(), exit::RUNTIME);
    let server = KageMcp::new(data, &args)?
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| io(&e))?;
    server.waiting().await.map_err(|e| io(&e))?;
    Ok(exit::OK)
}

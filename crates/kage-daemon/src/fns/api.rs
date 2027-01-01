//! GraphQL and gRPC through the daemon: every request is checked against the egress policy,
//! paced, counted against the session's budget and recorded (origin `api`).

use std::future::Future;
use std::pin::Pin;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use kage_api::graphql::{GqlTransport, Operation, build_request, send};
use kage_api::grpc::frame::Compression;
use kage_api::grpc::reflection::{BeforeCall, Reflector, reflection_symbol};
use kage_api::grpc::schema::DescriptorPool;
use kage_api::grpc::{Wire, call_json, normalize_path};
use kage_api::http::{ClientConfig, Connection, HttpRequest, HttpResponse, Transport, Version};
use kage_proxy::{RawExchange, ReplayMode, SpecImportOptions};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};

use super::http::{Draft, SendOpts, send_draft, spend};
use crate::daemon::Cx;
use crate::util::proxy_err;

/// Response bytes kept per GraphQL reply.
const MAX_REPLY: usize = 1 << 20;

/// `NAME: VALUE` strings to pairs.
fn header_pairs(a: &Args<'_>) -> Result<Vec<(String, String)>, CallError> {
    a.strings("headers")
        .iter()
        .map(|h| {
            h.split_once(':')
                .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                .ok_or_else(|| {
                    CallError::usage(format!("header {h:?} must look like `Name: value`"))
                        .with_hint("format each entry as \"Name: value\"")
                })
        })
        .collect()
}

fn timeout_of(a: &Args<'_>) -> Result<Duration, CallError> {
    Ok(Duration::from_secs(
        u64::try_from(a.i64_or("timeout", 30)?.clamp(1, 600)).unwrap_or(30),
    ))
}

/// Sends kage-api's GraphQL requests as the session, through `send_draft`.
struct DaemonTransport {
    cx: Cx,
    persona: Option<String>,
    timeout: Duration,
    /// The recorded exchange of the last request (proxy mode records it).
    exchange: std::sync::Mutex<Option<String>>,
    /// The first non-runtime gate error (`budget`, `scope_blocked`, `usage`, `not_found`, `cancelled`).
    gate_err: GateErr,
}

impl Transport for DaemonTransport {
    fn send<'a>(
        &'a self,
        req: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, String>> + Send + 'a>> {
        Box::pin(async move {
            gate_tripped(&self.gate_err)?;
            let draft = Draft {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: req.body,
                ..Draft::default()
            };
            let opts = SendOpts {
                persona: self.persona.clone(),
                mode: ReplayMode::Proxy,
                http: None,
                hooks: false,
                origin: kage_proxy::origin::API.to_owned(),
                timeout: self.timeout,
                rps: None,
                after_persona: None,
                raw_verbatim: false,
                refresh: true,
                profile: None,
            };
            let (r, _, _) = send_draft(&self.cx, draft, opts)
                .await
                .map_err(|e| gate_record(&self.gate_err, e))?;
            if !r.exchange_id.is_empty() {
                *self.exchange.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(r.exchange_id.clone());
            }
            let truncated = r.body.len() > MAX_REPLY;
            let mut body = r.body;
            body.truncate(MAX_REPLY);
            Ok(HttpResponse {
                status: u16::try_from(r.status).unwrap_or(0),
                headers: r
                    .headers
                    .iter()
                    .map(|h| (h.name.to_ascii_lowercase(), h.value.clone()))
                    .collect(),
                body,
                trailers: Vec::new(),
                truncated,
            })
        })
    }
}

fn validate_persona(
    sessions: &kage_session::Registry,
    persona: Option<&str>,
) -> Result<(), CallError> {
    if let Some(p) = persona {
        sessions.snapshot(p).ok_or_else(|| {
            CallError::not_found(format!("persona {p}"))
                .with_hint("list personas with `kage persona ls`")
        })?;
    }
    Ok(())
}

fn transport(cx: &Cx, a: &Args<'_>) -> Result<DaemonTransport, CallError> {
    let persona = a.str("persona");
    validate_persona(cx.d.traffic.sessions(), persona.as_deref())?;
    Ok(DaemonTransport {
        cx: cx.clone(),
        persona,
        timeout: timeout_of(a)?,
        exchange: std::sync::Mutex::new(None),
        gate_err: GateErr::default(),
    })
}

/// A connection for gRPC: the egress gate decides where it may go.
async fn grpc_conn(
    cx: &Cx,
    a: &Args<'_>,
    endpoint: &str,
    wire: Wire,
) -> Result<Connection, CallError> {
    crate::egress::check(cx, endpoint).await?;
    let version = if a.bool("http3")? {
        Version::Http3
    } else {
        wire.http_version()
    };
    let resolve = crate::egress::EgressGate::for_session(cx).map(|g| {
        if version == Version::Http3 {
            kage_intruder::gated_resolve_udp(g)
        } else {
            kage_intruder::gated_resolve(g)
        }
    });
    let tls_policy = cx.d.traffic.upstream_tls();
    let cfg = ClientConfig {
        resolve,
        timeout: timeout_of(a)?,
        verify_certificates: tls_policy.verifies(),
        tls_policy: Some(tls_policy),
        upstream: cx.d.traffic.upstream_for(endpoint),
    };
    Connection::open(&cfg, endpoint, version)
        .await
        .map_err(CallError::runtime)
}

/// Largest descriptor set read.
pub(super) const MAX_DESCRIPTOR_SET: u64 = 16 << 20;
/// Largest `graphql.recover` wordlist read.
const MAX_WORDLIST: u64 = 64 << 20;

/// A schema from a descriptor-set file inside the project (DR-3).
fn descriptor_pool(cx: &Cx, path: &str) -> Result<DescriptorPool, CallError> {
    let (_, bytes) =
        crate::confine::read_confined(&cx.d, path, MAX_DESCRIPTOR_SET, "descriptor_set")?;
    kage_api::grpc::schema::pool_from_file(&bytes).map_err(CallError::usage)
}

/// [`descriptor_pool`] off the async worker threads.
async fn descriptor_pool_async(cx: &Cx, path: String) -> Result<DescriptorPool, CallError> {
    let cx = cx.clone();
    tokio::task::spawn_blocking(move || descriptor_pool(&cx, &path))
        .await
        .map_err(|e| CallError::runtime(e.to_string()))?
}

/// Offline `descriptor_set` inspection reads local files only; server reflection sends traffic.
fn grpc_schema_effect(v: &Value) -> Effect {
    let a = Args::new("grpc", v);
    if a.str("endpoint").is_none() && a.str("descriptor_set").is_some() {
        Effect::Reads
    } else {
        Effect::Sends
    }
}

fn wire_of(a: &Args<'_>) -> Result<Wire, CallError> {
    Wire::from_str(&a.str_or("wire", "grpc")).map_err(|e| {
        CallError::usage(e)
            .with_hint("pass wire: \"grpc\", \"grpc-web\", \"grpc-web-text\" or \"connect\"")
    })
}

type Admitted = (Arc<crate::pools::Pool>, String, crate::pools::Permit);

/// A slot in the caller's resource pool (its job's, else `default`) for gRPC calls to
/// `endpoint`; returns the pool and host to report the answer to.
async fn admit_slot(cx: &Cx, endpoint: &str) -> Result<Admitted, CallError> {
    let host = host_of(endpoint);
    let pool =
        cx.d.pools
            .get(cx.job.as_ref().map_or("default", |j| j.pool.as_str()))?;
    let permit = pool.acquire(&host, cx.job.as_deref()).await?;
    Ok((pool, host, permit))
}

/// Waits for `host`'s pace (the call's rate, else the configured one).
async fn pace(cx: &Cx, host: &str) -> Result<(), CallError> {
    let rps = cx
        .rps
        .unwrap_or_else(|| cx.d.config.get().pacer.rps.unwrap_or(10.0));
    pace_with(&cx.d.pacer, host, rps, cx.job.as_deref()).await
}

async fn pace_with(
    pacer: &crate::pacer::Pacer,
    host: &str,
    rps: f64,
    ctl: Option<&crate::jobs::JobCtl>,
) -> Result<(), CallError> {
    if !host.is_empty() {
        pacer.acquire_ctl(host, rps, ctl).await?;
    }
    Ok(())
}

/// The host's pace, then [`admit_slot`]: a pacer wait never holds a pool slot.
async fn admit(cx: &Cx, endpoint: &str) -> Result<Admitted, CallError> {
    pace(cx, &host_of(endpoint)).await?;
    admit_slot(cx, endpoint).await
}

fn host_of(endpoint: &str) -> String {
    url::Url::parse(endpoint)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// URL-prefix scope rules see both reflection paths (v1, then the v1alpha fallback).
fn check_reflection(cx: &Cx, endpoint: &str) -> Result<(), CallError> {
    let base = endpoint.trim_end_matches('/');
    for svc in [
        "grpc.reflection.v1.ServerReflection",
        "grpc.reflection.v1alpha.ServerReflection",
    ] {
        crate::egress::check_url(cx, &format!("{base}/{svc}/ServerReflectionInfo"))?;
    }
    Ok(())
}

/// The first gate error of a reflection or GraphQL session, kept whole (its code survives).
type GateErr = Arc<std::sync::Mutex<Option<CallError>>>;

/// Returns `Err` when a prior gate error already tripped `err`.
fn gate_tripped(err: &GateErr) -> Result<(), String> {
    if let Some(e) = err.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
        return Err(format!("{}: {}", e.code, e.message));
    }
    Ok(())
}

/// Stores the first non-`"runtime"` `CallError` in `err` and formats it for `Transport`.
fn gate_record(err: &GateErr, e: CallError) -> String {
    let msg = format!("{}: {}", e.code, e.message);
    if e.code != "runtime" {
        let mut g = err.lock().unwrap_or_else(|p| p.into_inner());
        if g.is_none() {
            *g = Some(e);
        }
    }
    msg
}

/// Bills and paces each reflection RPC to `host`; stops the session at the first budget error.
/// With `prepaid`, the first RPC was billed (and paced) before the connection was dialed.
fn reflect_gate(cx: &Cx, host: String, err: GateErr, prepaid: bool) -> BeforeCall {
    let cx = cx.clone();
    let prepaid = Arc::new(std::sync::atomic::AtomicBool::new(prepaid));
    Box::new(move || {
        let (cx, host, err) = (cx.clone(), host.clone(), Arc::clone(&err));
        let first_paid = prepaid.swap(false, std::sync::atomic::Ordering::Relaxed);
        Box::pin(async move {
            if first_paid {
                return Ok(());
            }
            if let Err(e) = spend(&cx, 1) {
                let m = format!("{}: {}", e.code, e.message);
                *err.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
                return Err(m);
            }
            if let Err(e) = pace(&cx, &host).await {
                let m = format!("{}: {}", e.code, e.message);
                *err.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
                return Err(m);
            }
            Ok(())
        })
    })
}

/// The gate's error when it stopped the session, else `e`.
fn gate_or(err: &GateErr, e: String) -> CallError {
    gate_err(err).unwrap_or_else(|| CallError::runtime(e))
}

fn gate_err(err: &GateErr) -> Option<CallError> {
    err.lock().unwrap_or_else(|p| p.into_inner()).take()
}

/// The recorded form of a gRPC exchange (origin api, the session's tag).
fn raw_of(cx: &Cx, res: &kage_api::grpc::CallResult) -> RawExchange {
    let mut response_headers = res.headers.clone();
    response_headers.extend(res.trailers.iter().cloned());
    RawExchange {
        method: res.request.method.clone(),
        url: res.request.url.clone(),
        status: i32::from(res.http_status),
        request_headers: res.request.headers.clone(),
        request_body: res.request.body.clone(),
        response_headers,
        response_body: res.response_body.clone(),
        origin: kage_proxy::origin::API.to_owned(),
        tag: cx.s.tag.clone(),
        ..RawExchange::default()
    }
}

/// Records a reflection session's exchanges; their ids.
async fn record_calls(
    cx: &Cx,
    calls: Vec<kage_api::grpc::CallResult>,
) -> Result<Vec<String>, CallError> {
    let raws: Vec<RawExchange> = calls.iter().map(|c| raw_of(cx, c)).collect();
    let d = cx.d.clone();
    tokio::task::spawn_blocking(move || {
        raws.into_iter()
            .map(|r| d.traffic.record_raw(r))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|e| CallError::runtime(e.to_string()))?
    .map_err(proxy_err)
}

/// The `encoding` option: a gRPC message coding (`gzip`, `deflate`, `zstd`), `None` when absent.
fn encoding_of(a: &Args<'_>) -> Result<Option<Compression>, CallError> {
    a.str("encoding")
        .map(|e| {
            Compression::parse(&e).ok_or_else(|| {
                CallError::usage(format!(
                    "unknown encoding {e} (identity, gzip, deflate, zstd)"
                ))
                .with_hint("pass encoding: \"gzip\", \"deflate\", \"zstd\" or omit")
            })
        })
        .transpose()
}

pub(super) fn register(r: &mut Registry<Cx>) {
    let common: &[(&str, &str, &str)] = &[
        (
            "headers",
            "array",
            "array of \"Name: value\" request headers",
        ),
        ("persona", "string", "send as this persona (cookies, auth)"),
        (
            "timeout",
            "int",
            "seconds per request (default 30, range 1-600)",
        ),
    ];
    let mut query_opts = vec![
        ("variables", "map", "variables map (or JSON object string)"),
        ("operation_name", "string", "operation name"),
        (
            "transport",
            "string",
            "post-json (default), get, post-form or batch",
        ),
    ];
    query_opts.extend_from_slice(common);
    r.register(
        FnDesc::new("graphql.query", Effect::Sends)
            .takes_secrets()
            .doc("Sends one GraphQL operation as the session (recorded, origin api; scope, pacer and budget apply). Returns {status, data, errors, errors_truncated, truncated, x?} (x omitted if unrecorded).")
            .example("graphql.query(\"https://t.com/graphql\", \"query($id: ID!) { user(id: $id) { name } }\", #{variables: #{id: \"1\"}})")
            .arg("url", "string", "GraphQL endpoint")
            .arg("query", "string", "GraphQL operation")
            .returns("map")
            .opts(&query_opts)
            .enum_values("transport", &["post-json", "get", "post-form", "batch"]),
        |cx: Cx, v| async move {
            let a = Args::new("graphql.query", &v);
            let url = a.req_str("url")?;
            let mut op = Operation::new(a.req_str("query")?);
            op.variables = match a.get("variables") {
                None | Some(Value::Null) => None,
                // A JSON object written as text (CLI, MCP clients that stringify).
                Some(Value::String(s)) => Some(serde_json::from_str(s).map_err(|e| {
                    CallError::usage(format!("variables: {e}"))
                        .with_hint("pass a JSON object map, e.g. variables: #{id: \"1\"}")
                })?),
                Some(v) => Some(v.clone()),
            };
            op.operation_name = a.str("operation_name");
            let tr = GqlTransport::from_str(&a.str_or("transport", "post-json")).map_err(|e| {
                CallError::usage(e)
                    .with_hint("pass transport: \"post-json\", \"get\", \"post-form\" or \"batch\"")
            })?;
            let req = build_request(&url, &header_pairs(&a)?, tr, &[op]).map_err(CallError::usage)?;
            let t = transport(&cx, &a)?;
            let reply = send(&t, req).await.map_err(|e| gate_or(&t.gate_err, e))?;
            if let Some(e) = gate_err(&t.gate_err) {
                return Err(e);
            }
            let data = reply.json.as_ref().map(|j| j.get("data").cloned().unwrap_or_else(|| j.clone()));
            let mut out = json!({"status": reply.status, "data": data, "errors": reply.errors, "errors_truncated": reply.errors_truncated, "truncated": reply.truncated});
            if let Some(id) = t.exchange.lock().unwrap_or_else(|e| e.into_inner()).take() {
                out["x"] = json!(Handle::exchange(&id));
            }
            Ok(out)
        },
    );
    let mut introspect_opts = vec![(
        "import",
        "bool",
        "also import every query and mutation as a request-only exchange (as import.spec)",
    )];
    introspect_opts.extend_from_slice(common);
    r.register(
        FnDesc::new("graphql.introspect", Effect::Sends)
            .takes_secrets()
            .doc("Runs GraphQL introspection with bypass variants (newline after __schema, GET, form) until one answers. Returns {used, attempts, summary?, sdl?, imported?, schema?}; import=true adds every operation to history.")
            .example(r#"graphql.introspect("https://t.com/graphql", #{import: true}).summary"#)
            .arg("url", "string", "GraphQL endpoint")
            .returns("map")
            .opts(&introspect_opts),
        |cx: Cx, v| async move {
            let a = Args::new("graphql.introspect", &v);
            let url = a.req_str("url")?;
            let t = transport(&cx, &a)?;
            let out = kage_api::graphql::introspection::introspect(&t, &url, &header_pairs(&a)?)
                .await
                .map_err(|e| gate_or(&t.gate_err, e))?;
            if let Some(e) = gate_err(&t.gate_err) {
                return Err(e);
            }
            let mut res = json!({"used": out.used, "attempts": out.attempts});
            if let Some(schema) = &out.schema {
                res["summary"] = serde_json::to_value(kage_api::graphql::introspection::summarize(schema)).unwrap_or_default();
                res["sdl"] = json!(kage_api::graphql::introspection::to_sdl(schema));
                if a.bool("import")? {
                    let doc = json!({"__schema": schema}).to_string();
                    let opts = SpecImportOptions { base_url: url.clone(), ..SpecImportOptions::default() };
                    let d = cx.d.clone();
                    let imported = tokio::task::spawn_blocking(move || d.traffic.import_spec(doc.as_bytes(), opts))
                        .await
                        .map_err(|e| CallError::runtime(e.to_string()))?
                        .map_err(proxy_err)?;
                    res["imported"] = serde_json::to_value(imported).unwrap_or_default();
                }
            } else {
                res["schema"] = Value::Null;
            }
            Ok(res)
        },
    );
    r.register(
        FnDesc::new("graphql.fingerprint", Effect::Sends)
            .takes_secrets()
            .doc("Identifies the GraphQL engine from validation errors (at most 8 requests).")
            .example(r#"graphql.fingerprint("https://t.com/graphql", #{persona: "alice"})"#)
            .arg("url", "string", "GraphQL endpoint")
            .returns("map")
            .opts(common),
        |cx: Cx, v| async move {
            let a = Args::new("graphql.fingerprint", &v);
            let url = a.req_str("url")?;
            let t = transport(&cx, &a)?;
            let fp = kage_api::graphql::fingerprint::fingerprint(&t, &url, &header_pairs(&a)?)
                .await
                .map_err(|e| gate_or(&t.gate_err, e))?;
            if let Some(e) = gate_err(&t.gate_err) {
                return Err(e);
            }
            serde_json::to_value(fp).map_err(|e| CallError::runtime(e.to_string()))
        },
    );
    let grpc_common: &[(&str, &str, &str)] = &[
        (
            "wire",
            "string",
            "grpc (default), grpc-web, grpc-web-text or connect",
        ),
        ("headers", "array", "array of \"Name: value\" metadata"),
        ("timeout", "int", "seconds (default 30, range 1-600)"),
        ("http3", "bool", "use HTTP/3 (https only, default false)"),
    ];
    let mut ls_opts = vec![(
        "descriptor_set",
        "path",
        "FileDescriptorSet (or base64 FileDescriptorProto lines) inside the project for offline listing",
    )];
    ls_opts.extend_from_slice(grpc_common);
    r.register(
        FnDesc::new("grpc.ls", Effect::Sends)
            .dynamic_effect(grpc_schema_effect)
            .takes_secrets()
            .doc("Lists gRPC services and methods via server reflection (recorded, origin api) or offline from descriptor_set. Returns {services: [{name, methods?}], recorded, schema} (max 50 services).")
            .example(r#"grpc.ls("https://t.com:443", #{wire: "grpc-web"}).services"#)
            .opt_arg("endpoint", "string", "https://host:port")
            .returns("map")
            .opts(&ls_opts)
            .enum_values("wire", &["grpc", "grpc-web", "grpc-web-text", "connect"]),
        |cx: Cx, v| async move {
            let a = Args::new("grpc.ls", &v);
            let endpoint = match (a.str("endpoint"), a.str("descriptor_set")) {
                (Some(e), None) => e,
                (None, Some(path)) => {
                    let pool = descriptor_pool_async(&cx, path).await?;
                    let services: Vec<Value> = kage_api::grpc::schema::service_list(&pool, 50)
                        .into_iter()
                        .map(|(name, methods)| json!({"name": name, "methods": methods}))
                        .collect();
                    return Ok(json!({"services": services, "recorded": 0, "schema": "descriptor_set"}));
                }
                _ => {
                    return Err(CallError::usage("pass exactly one of endpoint or descriptor_set")
                        .with_hint("pass endpoint: \"https://host:443\" or descriptor_set: \"api.pb\""));
                }
            };
            let wire = wire_of(&a)?;
            let metadata = header_pairs(&a)?;
            check_reflection(&cx, &endpoint)?;
            // The first reflection RPC is billed and paced before anything is dialed.
            super::http::spend_async(&cx, 1).await?;
            let (_, host, _slot) = admit(&cx, &endpoint).await?;
            let mut conn = grpc_conn(&cx, &a, &endpoint, wire).await?;
            let err = GateErr::default();
            let mut refl = Reflector::new(&endpoint, wire, &metadata, timeout_of(&a)?)
                .on_call(reflect_gate(&cx, host, Arc::clone(&err), true));
            let names = match refl.list_services(&mut conn).await {
                Ok(n) => n,
                Err(e) => {
                    record_calls(&cx, std::mem::take(&mut refl.calls)).await?;
                    return Err(gate_or(&err, e));
                }
            };
            let mut services = Vec::with_capacity(names.len());
            for name in names.iter().take(50) {
                if err.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
                    break;
                }
                let mut entry = json!({"name": name});
                if let Ok(pool) = refl
                    .pool_for_symbols(&mut conn, std::slice::from_ref(name))
                    .await
                    && let Some(svc) = pool.get_service_by_name(name)
                {
                    let methods: Vec<String> = svc
                        .methods()
                        .map(|m| format!("{}/{}", svc.full_name(), m.name()))
                        .collect();
                    entry["methods"] = json!(methods);
                }
                services.push(entry);
            }
            let recorded = record_calls(&cx, std::mem::take(&mut refl.calls)).await?.len();
            if let Some(e) = gate_err(&err) {
                return Err(e);
            }
            Ok(json!({"services": services, "recorded": recorded, "schema": "reflection"}))
        },
    );
    let mut call_opts = vec![
        (
            "message",
            "any",
            "request message as JSON (an array sends one message per element; default {})",
        ),
        (
            "descriptor_set",
            "path",
            "schema instead of reflection: FileDescriptorSet or base64 FileDescriptorProto lines",
        ),
        ("raw", "bool", "schema-less: JSON keyed by field number"),
        (
            "encoding",
            "string",
            "compress request: identity, gzip, deflate or zstd (replies always decode)",
        ),
    ];
    call_opts.extend_from_slice(grpc_common);
    r.register(
        FnDesc::new("grpc.call", Effect::Sends)
            .takes_secrets()
            .doc("Calls a gRPC, gRPC-Web or Connect method with a JSON message (types from reflection or descriptor_set). Recorded as origin api under scope, pacer and budget; returns {grpc_status, grpc_status_name, messages, trailers, x, …}.")
            .example("grpc.call(\"https://t:443\", \"acme.v1.Users/Get\", #{message: #{id: 7}})")
            .arg("endpoint", "string", "https://host:port")
            .arg("method", "string", "pkg.Service/Method")
            .returns("map")
            .opts(&call_opts)
            .enum_values("wire", &["grpc", "grpc-web", "grpc-web-text", "connect"])
            .enum_values("encoding", &["identity", "gzip", "deflate", "zstd"]),
        |cx: Cx, v| async move {
            let a = Args::new("grpc.call", &v);
            let endpoint = a.req_str("endpoint")?;
            let path = normalize_path(&a.req_str("method")?)
                .map_err(|e| CallError::usage(e).with_hint("format method as pkg.Service/Method"))?;
            let wire = wire_of(&a)?;
            let metadata = header_pairs(&a)?;
            let compression = encoding_of(&a)?.unwrap_or(Compression::Identity);
            let timeout = timeout_of(&a)?;
            let message = a.get("message").filter(|m| !m.is_null()).cloned().unwrap_or_else(|| json!({}));
            // URL-prefix scope rules see the RPC path, not just the authority.
            let base = endpoint.trim_end_matches('/');
            let slash = if path.starts_with('/') { "" } else { "/" };
            crate::egress::check_url(&cx, &format!("{base}{slash}{path}"))?;
            let raw = a.bool("raw")?;
            let descriptor_set = a.str("descriptor_set");
            let reflect = !raw && descriptor_set.is_none();
            if reflect {
                check_reflection(&cx, base)?;
            }
            let preloaded_pool = match (raw, descriptor_set) {
                (false, Some(path)) => Some(descriptor_pool_async(&cx, path).await?),
                _ => None,
            };
            super::http::spend_async(&cx, 1).await?;
            let (rpool, host, _slot) = admit(&cx, &endpoint).await?;
            let mut conn = grpc_conn(&cx, &a, &endpoint, wire).await?;
            let pool = match (raw, preloaded_pool) {
                (true, _) => None,
                (false, Some(pool)) => Some(pool),
                (false, None) => {
                    let err = GateErr::default();
                    let mut refl = Reflector::new(&endpoint, wire, &metadata, timeout)
                        .on_call(reflect_gate(&cx, host.clone(), Arc::clone(&err), false));
                    let found = refl.pool_for_symbols(&mut conn, &[reflection_symbol(&path).to_owned()]).await;
                    record_calls(&cx, std::mem::take(&mut refl.calls)).await?;
                    Some(found.map_err(|e| {
                        gate_err(&err).unwrap_or_else(|| {
                            CallError::runtime(e).with_hint("no server reflection? pass descriptor_set, or raw=true")
                        })
                    })?)
                }
            };
            let done = call_json(&mut conn, &endpoint, wire, &path, &metadata, timeout, pool.as_ref(), &message, compression)
                .await
                .map_err(CallError::runtime)?;
            let res = &done.result;
            if let Some((wait, strikes)) = rpool.observe(&host, res.http_status, kage_api::grpc::first(&res.headers, "retry-after")) {
                crate::pools::backoff_event(&cx.d, &cx.s.id, &rpool.name, &host, res.http_status, wait, strikes);
            }
            let d = cx.d.clone();
            let raw = raw_of(&cx, res);
            let x = tokio::task::spawn_blocking(move || d.traffic.record_raw(raw))
                .await
                .map_err(|e| CallError::runtime(e.to_string()))?
                .map_err(proxy_err)?;
            let mut out = done.view;
            out["x"] = json!(Handle::new(Kind::Exchange, x).to_string());
            Ok(out)
        },
    );
    let mut describe_opts = vec![
        (
            "endpoint",
            "string",
            "https://host:port, described through server reflection",
        ),
        (
            "descriptor_set",
            "path",
            "schema file instead (FileDescriptorSet or base64 FileDescriptorProto lines; inside the project)",
        ),
    ];
    describe_opts.extend_from_slice(grpc_common);
    r.register(
        FnDesc::new("grpc.describe", Effect::Sends)
            .dynamic_effect(grpc_schema_effect)
            .takes_secrets()
            .doc("Renders the proto definition of a service, method, message or enum from reflection or descriptor_set. Reflection RPCs are recorded (origin api); returns {symbol, proto, schema}.")
            .example(r#"grpc.describe("acme.v1.Users", #{endpoint: "https://t.com:443"}).proto"#)
            .arg("symbol", "string", "service, pkg.Svc/Method, message or enum")
            .returns("map")
            .opts(&describe_opts)
            .enum_values("wire", &["grpc", "grpc-web", "grpc-web-text", "connect"]),
        |cx: Cx, v| async move {
            let a = Args::new("grpc.describe", &v);
            let symbol = a.req_str("symbol")?;
            let (pool, source) = match (a.str("endpoint"), a.str("descriptor_set")) {
                (None, Some(path)) => (descriptor_pool_async(&cx, path).await?, "descriptor_set"),
                (Some(endpoint), None) => {
                    let wire = wire_of(&a)?;
                    let metadata = header_pairs(&a)?;
                    check_reflection(&cx, &endpoint)?;
                    super::http::spend_async(&cx, 1).await?;
                    let (_, host, _slot) = admit(&cx, &endpoint).await?;
                    let mut conn = grpc_conn(&cx, &a, &endpoint, wire).await?;
                    let err = GateErr::default();
                    let mut refl = Reflector::new(&endpoint, wire, &metadata, timeout_of(&a)?)
                        .on_call(reflect_gate(&cx, host, Arc::clone(&err), true));
                    let found = refl
                        .pool_for_symbols(&mut conn, &[reflection_symbol(&symbol).to_owned()])
                        .await;
                    record_calls(&cx, std::mem::take(&mut refl.calls)).await?;
                    (found.map_err(|e| gate_or(&err, e))?, "reflection")
                }
                _ => {
                    return Err(CallError::usage(
                        "grpc.describe: pass endpoint (server reflection) or descriptor_set",
                    )
                    .with_hint("pass endpoint: \"https://host:443\" or descriptor_set: \"api.pb\""));
                }
            };
            let proto = kage_api::grpc::schema::render(&pool, &symbol).map_err(CallError::usage)?;
            Ok(json!({"symbol": symbol, "proto": proto, "schema": source}))
        },
    );
    r.register(
        FnDesc::new("grpc.decode", Effect::Reads)
            .doc("Decodes a gRPC body (frames with trailers, or one bare message) to JSON offline. Pass descriptor_set and message_type for typed output.")
            .example(r#"grpc.decode(#{hex: "00000000020807", descriptor_set: "api.pb", message_type: "acme.v1.User"})"#)
            .returns("map")
            .opts(&[
                ("base64", "string", "body as base64 or gRPC-Web text"),
                ("hex", "string", "body as hex (optional 0x prefix)"),
                ("descriptor_set", "path", "schema file inside the project"),
                ("message_type", "string", "message type for typed decode (e.g. acme.v1.Order)"),
                ("bare", "bool", "decode as one bare message even if framed (default false)"),
                ("encoding", "string", "body grpc-encoding: identity, gzip, deflate or zstd"),
            ])
            .enum_values("encoding", &["identity", "gzip", "deflate", "zstd"]),
        |cx: Cx, v| async move {
            use base64::Engine as _;
            let a = Args::new("grpc.decode", &v);
            let raw = match (a.text("base64"), a.text("hex")) {
                (Some(b), None) => kage_api::grpc::frame::text_decode(b.as_bytes()).or_else(|_| {
                    base64::engine::general_purpose::STANDARD
                        .decode(b.trim())
                        .map_err(|e| {
                            CallError::usage(format!("invalid base64: {e}"))
                                .with_hint("pass valid base64/gRPC-Web text or use hex")
                        })
                })?,
                (None, Some(h)) => {
                    let clean: String = h.chars().filter(|c| !c.is_whitespace()).collect();
                    hex::decode(clean.trim_start_matches("0x")).map_err(|e| {
                        CallError::usage(format!("invalid hex: {e}"))
                            .with_hint("pass hex bytes (optional 0x prefix)")
                    })?
                }
                _ => {
                    return Err(CallError::usage("one of base64 or hex is required")
                        .with_hint("pass either base64 or hex (not both)"));
                }
            };
            let pool = match (a.str("descriptor_set"), a.str("message_type")) {
                (Some(path), _) => Some(descriptor_pool_async(&cx, path).await?),
                (None, Some(_)) => {
                    return Err(CallError::usage("message_type requires descriptor_set")
                        .with_hint("add descriptor_set: \"api.pb\" or drop message_type"));
                }
                (None, None) => None,
            };
            let message_type = a.str("message_type");
            let typed = pool.as_ref().zip(message_type.as_deref());
            let encoding = encoding_of(&a)?.map(Compression::name);
            kage_api::grpc::decode_body(&raw, a.bool("bare")?, typed, encoding).map_err(CallError::usage)
        },
    );
    let mut recover_opts = vec![
        (
            "wordlist",
            "path",
            "candidate names file, one per line (inside the project, ≤ 64 MiB)",
        ),
        ("words", "array", "array of extra candidate names"),
        (
            "max_requests",
            "int",
            "request cap (default 300, range 1-100000)",
        ),
        (
            "max_depth",
            "int",
            "levels below root types (default 2, range 0-10)",
        ),
    ];
    recover_opts.extend_from_slice(common);
    r.register(
        FnDesc::new("graphql.recover", Effect::Sends)
            .takes_secrets()
            .doc("Recovers a GraphQL schema from field suggestions when introspection is disabled. Each probe obeys scope, pacer and budget; returns {roots, requests_used, complete, fields_found, types, sdl, error}.")
            .example(r#"graphql.recover("https://t.com/graphql", #{words: ["user", "users", "me"], max_requests: 50}).sdl"#)
            .arg("url", "string", "GraphQL endpoint")
            .returns("map")
            .opts(&recover_opts),
        |cx: Cx, v| async move {
            let a = Args::new("graphql.recover", &v);
            let url = a.req_str("url")?;
            let mut candidates = a.strings("words");
            if let Some(p) = a.str("wordlist") {
                let (_, bytes) = crate::confine::read_confined(&cx.d, &p, MAX_WORDLIST, "wordlist")?;
                candidates.extend(String::from_utf8_lossy(&bytes).lines().map(str::to_owned));
            }
            if candidates.is_empty() {
                return Err(CallError::usage("wordlist or words is required")
                    .with_hint("pass words: [\"user\", \"me\"] or wordlist: \"names.txt\""));
            }
            let cfg = kage_api::graphql::recover::RecoverConfig {
                candidates,
                max_requests: usize::try_from(a.i64_or("max_requests", 300)?.clamp(1, 100_000)).unwrap_or(300),
                max_depth: usize::try_from(a.i64_or("max_depth", 2)?.clamp(0, 10)).unwrap_or(2),
                ..kage_api::graphql::recover::RecoverConfig::default()
            };
            let t = transport(&cx, &a)?;
            let out = kage_api::graphql::recover::recover(&t, &url, &header_pairs(&a)?, &cfg)
                .await
                .map_err(|e| gate_or(&t.gate_err, e))?;
            if let Some(e) = gate_err(&t.gate_err) {
                return Err(e);
            }
            Ok(json!({
                "roots": out.roots,
                "requests_used": out.requests_used,
                "complete": out.complete,
                "fields_found": out.fields_found(),
                "types": out.types,
                "sdl": out.to_sdl(),
                "error": out.error,
            }))
        },
    );
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct GatedMockTransport {
        gate_err: GateErr,
        calls: AtomicUsize,
        fail_at: usize,
        err: CallError,
        body: &'static [u8],
    }

    impl Transport for GatedMockTransport {
        fn send<'a>(
            &'a self,
            _req: HttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, String>> + Send + 'a>> {
            Box::pin(async move {
                gate_tripped(&self.gate_err)?;
                let n = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
                if n >= self.fail_at {
                    return Err(gate_record(&self.gate_err, self.err.clone()));
                }
                Ok(HttpResponse {
                    status: 400,
                    headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    body: self.body.to_vec(),
                    trailers: Vec::new(),
                    truncated: false,
                })
            })
        }
    }

    #[test]
    fn grpc_ls_and_describe_effect_is_reads_only_for_offline_descriptor_set() {
        let mut r = Registry::new();
        register(&mut r);
        for name in ["grpc.ls", "grpc.describe"] {
            let desc = r.get(name).expect("registered");
            assert_eq!(
                desc.effect_of(&json!({"descriptor_set": "schema.pb"})),
                Effect::Reads,
                "{name} offline descriptor_set"
            );
            assert_eq!(
                desc.effect_of(&json!({"endpoint": "", "descriptor_set": "schema.pb"})),
                Effect::Reads,
                "{name} empty endpoint + descriptor_set"
            );
            assert_eq!(
                desc.effect_of(&json!({"endpoint": "https://h:443"})),
                Effect::Sends,
                "{name} remote endpoint"
            );
            assert_eq!(
                desc.effect_of(
                    &json!({"endpoint": "https://h:443", "descriptor_set": "schema.pb"})
                ),
                Effect::Sends,
                "{name} both endpoint and descriptor_set"
            );
            assert_eq!(
                desc.effect_of(&json!({})),
                Effect::Sends,
                "{name} neither arg"
            );
        }
    }

    #[test]
    fn validate_persona_rejects_missing_and_accepts_registered() {
        let reg = kage_session::Registry::new();
        assert!(validate_persona(&reg, None).is_ok());
        let err = validate_persona(&reg, Some("ghost")).expect_err("unknown persona");
        assert_eq!(err.code, "not_found");
        assert_eq!(err.message, "persona ghost");
        reg.upsert(kage_session::Persona {
            key: "alice".to_owned(),
            ..kage_session::Persona::default()
        });
        assert!(validate_persona(&reg, Some("alice")).is_ok());
    }

    #[test]
    fn gate_err_preserves_first_non_runtime_and_ignores_runtime() {
        let gate = GateErr::default();
        assert!(gate_tripped(&gate).is_ok());
        assert_eq!(
            gate_record(&gate, CallError::runtime("transient")),
            "runtime: transient"
        );
        assert!(gate_tripped(&gate).is_ok());
        assert_eq!(
            gate_or(&gate, "boom".to_owned()),
            CallError::runtime("boom")
        );

        for e in [
            CallError::budget("out of requests"),
            CallError::new("scope_blocked", "blocked host", kage_rpc::exit::DAEMON),
            CallError::usage("bad arg"),
            CallError::not_found("persona x"),
            CallError::new("cancelled", "job 1 cancelled", kage_rpc::exit::CANCELLED),
        ] {
            let g = GateErr::default();
            let msg = gate_record(&g, e.clone());
            assert!(msg.starts_with(&format!("{}: ", e.code)));
            assert!(gate_tripped(&g).is_err());
            // A subsequent error must not overwrite the first recorded gate error.
            let _ = gate_record(&g, CallError::usage("second"));
            assert_eq!(gate_or(&g, "fallback".to_owned()), e);
        }
    }

    #[tokio::test]
    async fn graphql_gate_err_short_circuits_and_surfaces_mid_run_budget_errors() {
        const DISABLED: &[u8] = br#"{"errors":[{"message":"introspection disabled"}]}"#;
        const QUERY_ROOT: &[u8] =
            br#"{"errors":[{"message":"Cannot query field \"IAmWrongField\" on type \"Query\"."}]}"#;

        // graphql.query preserves CallError code via gate_or.
        let t = GatedMockTransport {
            gate_err: GateErr::default(),
            calls: AtomicUsize::new(0),
            fail_at: 1,
            err: CallError::budget("request budget exhausted"),
            body: DISABLED,
        };
        let req = build_request(
            "https://t/graphql",
            &[],
            GqlTransport::PostJson,
            &[Operation::new("{ __typename }")],
        )
        .expect("req");
        let err = send(&t, req)
            .await
            .map_err(|e| gate_or(&t.gate_err, e))
            .expect_err("budget error");
        assert_eq!(err.code, "budget");
        assert_eq!(err.exit, kage_rpc::exit::BUDGET);

        // Attempt 1 gets HTTP 400, attempt 2 hits budget: introspect returns Ok(out),
        // subsequent attempts short-circuit, and gate_err surfaces the budget CallError.
        let t = GatedMockTransport {
            gate_err: GateErr::default(),
            calls: AtomicUsize::new(0),
            fail_at: 2,
            err: CallError::budget("request budget exhausted"),
            body: DISABLED,
        };
        let out = kage_api::graphql::introspection::introspect(&t, "https://t/graphql", &[])
            .await
            .map_err(|e| gate_or(&t.gate_err, e))
            .expect("introspect returns Ok after first HTTP reply");
        assert!(out.schema.is_none());
        assert_eq!(
            t.calls.load(Ordering::Relaxed),
            2,
            "must short-circuit after trip"
        );
        let err = gate_err(&t.gate_err).expect("budget error preserved");
        assert_eq!(err.code, "budget");
        assert_eq!(err.exit, kage_rpc::exit::BUDGET);

        // Same mid-run budget error in graphql.fingerprint.
        let t = GatedMockTransport {
            gate_err: GateErr::default(),
            calls: AtomicUsize::new(0),
            fail_at: 2,
            err: CallError::budget("request budget exhausted"),
            body: DISABLED,
        };
        let _fp = kage_api::graphql::fingerprint::fingerprint(&t, "https://t/graphql", &[])
            .await
            .map_err(|e| gate_or(&t.gate_err, e))
            .expect("fingerprint returns Ok after first HTTP reply");
        assert_eq!(
            t.calls.load(Ordering::Relaxed),
            2,
            "must short-circuit after trip"
        );
        let err = gate_err(&t.gate_err).expect("budget error preserved");
        assert_eq!(err.code, "budget");

        // Mid-run budget error in graphql.recover after root Query is identified:
        // recover returns Ok(out) with out.error set, and gate_err surfaces the budget error.
        let t = GatedMockTransport {
            gate_err: GateErr::default(),
            calls: AtomicUsize::new(0),
            fail_at: 2,
            err: CallError::budget("request budget exhausted"),
            body: QUERY_ROOT,
        };
        let cfg = kage_api::graphql::recover::RecoverConfig {
            candidates: vec!["user".to_owned(), "admin".to_owned()],
            max_requests: 10,
            max_depth: 1,
            ..kage_api::graphql::recover::RecoverConfig::default()
        };
        let rec = kage_api::graphql::recover::recover(&t, "https://t/graphql", &[], &cfg)
            .await
            .map_err(|e| gate_or(&t.gate_err, e))
            .expect("recover returns Ok with out.error set once root is found");
        assert!(rec.error.is_some());
        assert_eq!(t.calls.load(Ordering::Relaxed), 2);
        let err = gate_err(&t.gate_err).expect("budget error preserved");
        assert_eq!(err.code, "budget");

        // First-attempt scope_blocked returns Err directly with original code preserved.
        let t = GatedMockTransport {
            gate_err: GateErr::default(),
            calls: AtomicUsize::new(0),
            fail_at: 1,
            err: CallError::new("scope_blocked", "out of scope", kage_rpc::exit::DAEMON),
            body: DISABLED,
        };
        let err = kage_api::graphql::introspection::introspect(&t, "https://t/graphql", &[])
            .await
            .map_err(|e| gate_or(&t.gate_err, e))
            .expect_err("all attempts failed");
        assert_eq!(t.calls.load(Ordering::Relaxed), 1);
        assert_eq!(err.code, "scope_blocked");
    }

    #[tokio::test]
    async fn pace_with_cancels_when_job_is_cancelled() {
        let pacer = crate::pacer::Pacer::default();
        let ctl = crate::jobs::JobCtl::for_test(9);
        // Empty host does not wait even if cancelled.
        assert!(pace_with(&pacer, "", 0.05, Some(&ctl)).await.is_ok());
        // Consume the single burst token, then cancel before the next pace call.
        assert!(
            pace_with(&pacer, "slow.api.test", 0.05, Some(&ctl))
                .await
                .is_ok()
        );
        ctl.cancel.cancel();
        let err = pace_with(&pacer, "slow.api.test", 0.05, Some(&ctl))
            .await
            .expect_err("cancelled job must abort pace");
        assert_eq!(err.code, "cancelled");
        assert_eq!(err.exit, kage_rpc::exit::CANCELLED);
    }
}

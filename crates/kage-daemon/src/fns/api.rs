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
}

impl Transport for DaemonTransport {
    fn send<'a>(
        &'a self,
        req: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, String>> + Send + 'a>> {
        Box::pin(async move {
            let draft = Draft {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: String::from_utf8_lossy(&req.body).into_owned(),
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
            };
            let (r, _, _) = send_draft(&self.cx, draft, opts)
                .await
                .map_err(|e| format!("{}: {}", e.code, e.message))?;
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

fn transport(cx: &Cx, a: &Args<'_>) -> Result<DaemonTransport, CallError> {
    Ok(DaemonTransport {
        cx: cx.clone(),
        persona: a.str("persona"),
        timeout: timeout_of(a)?,
        exchange: std::sync::Mutex::new(None),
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

fn wire_of(a: &Args<'_>) -> Result<Wire, CallError> {
    Wire::from_str(&a.str_or("wire", "grpc")).map_err(CallError::usage)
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
async fn pace(cx: &Cx, host: &str) {
    if !host.is_empty() {
        let rps = cx
            .rps
            .unwrap_or_else(|| cx.d.config.get().pacer.rps.unwrap_or(10.0));
        cx.d.pacer.acquire(host, rps).await;
    }
}

/// The host's pace, then [`admit_slot`]: a pacer wait never holds a pool slot.
async fn admit(cx: &Cx, endpoint: &str) -> Result<Admitted, CallError> {
    pace(cx, &host_of(endpoint)).await;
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

/// The first gate error of a reflection session, kept whole (its code survives).
type GateErr = Arc<std::sync::Mutex<Option<CallError>>>;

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
            pace(&cx, &host).await;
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
                CallError::usage(format!("unknown encoding {e} (gzip, deflate, zstd)"))
            })
        })
        .transpose()
}

pub(super) fn register(r: &mut Registry<Cx>) {
    let common: &[(&str, &str, &str)] = &[
        ("headers", "array", "`Name: value` request headers"),
        ("persona", "string", "send as this persona (cookies, auth)"),
        ("timeout", "int", "seconds per request (default 30)"),
    ];
    let mut query_opts = vec![
        ("variables", "map", "variables"),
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
            .doc("Sends one GraphQL operation as the session (recorded, origin api; scope, pacer and budget apply). Returns {status, data, errors, x} (x absent when the proxy did not record it).")
            .example("graphql.query(\"https://t/graphql\", \"{ me { id } }\")")
            .arg("url", "string", "GraphQL endpoint")
            .arg("query", "string", "the operation")
            .returns("map")
            .opts(&query_opts),
        |cx: Cx, v| async move {
            let a = Args::new("graphql.query", &v);
            let url = a.req_str("url")?;
            let mut op = Operation::new(a.req_str("query")?);
            op.variables = match a.get("variables") {
                None | Some(Value::Null) => None,
                // A JSON object written as text (CLI, MCP clients that stringify).
                Some(Value::String(s)) => Some(serde_json::from_str(s).map_err(|e| CallError::usage(format!("variables: {e}")))?),
                Some(v) => Some(v.clone()),
            };
            op.operation_name = a.str("operation_name");
            let tr = GqlTransport::from_str(&a.str_or("transport", "post-json")).map_err(CallError::usage)?;
            let req = build_request(&url, &header_pairs(&a)?, tr, &[op]).map_err(CallError::usage)?;
            let t = transport(&cx, &a)?;
            let reply = send(&t, req).await.map_err(CallError::runtime)?;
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
            .doc("Runs the introspection query with bypass variants (newline after __schema, GET, form) until one answers. Returns {used, attempts, summary, sdl}; import=true adds every operation to history for repeater, intruder and scan.")
            .arg("url", "string", "GraphQL endpoint")
            .returns("map")
            .opts(&introspect_opts),
        |cx: Cx, v| async move {
            let a = Args::new("graphql.introspect", &v);
            let url = a.req_str("url")?;
            let t = transport(&cx, &a)?;
            let out = kage_api::graphql::introspection::introspect(&t, &url, &header_pairs(&a)?)
                .await
                .map_err(CallError::runtime)?;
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
            .doc("Identifies the GraphQL engine from its validation errors (at most 8 requests).")
            .arg("url", "string", "GraphQL endpoint")
            .returns("map")
            .opts(common),
        |cx: Cx, v| async move {
            let a = Args::new("graphql.fingerprint", &v);
            let url = a.req_str("url")?;
            let t = transport(&cx, &a)?;
            let fp = kage_api::graphql::fingerprint::fingerprint(&t, &url, &header_pairs(&a)?)
                .await
                .map_err(CallError::runtime)?;
            serde_json::to_value(fp).map_err(|e| CallError::runtime(e.to_string()))
        },
    );
    let grpc_common: &[(&str, &str, &str)] = &[
        (
            "wire",
            "string",
            "grpc (default), grpc-web, grpc-web-text or connect",
        ),
        ("headers", "array", "`Name: value` metadata"),
        ("timeout", "int", "seconds (default 30)"),
        ("http3", "bool", "over HTTP/3 (https only)"),
    ];
    let mut ls_opts = vec![(
        "descriptor_set",
        "path",
        "a FileDescriptorSet (or base64 FileDescriptorProto lines) inside the project: lists its services offline",
    )];
    ls_opts.extend_from_slice(grpc_common);
    r.register(
        FnDesc::new("grpc.ls", Effect::Sends)
            .takes_secrets()
            .doc("Services and methods through server reflection (each reflection RPC is paced, counted against the budget and recorded, origin api), or offline from a descriptor_set. Returns {services: [{name, methods}], recorded, schema}.")
            .opt_arg("endpoint", "string", "https://host:port")
            .returns("map")
            .opts(&ls_opts),
        |cx: Cx, v| async move {
            let a = Args::new("grpc.ls", &v);
            let endpoint = match (a.str("endpoint"), a.str("descriptor_set")) {
                (Some(e), None) => e,
                (None, Some(path)) => {
                    let pool = descriptor_pool(&cx, &path)?;
                    let services: Vec<Value> = kage_api::grpc::schema::service_list(&pool, 50)
                        .into_iter()
                        .map(|(name, methods)| json!({"name": name, "methods": methods}))
                        .collect();
                    return Ok(json!({"services": services, "recorded": 0, "schema": "descriptor_set"}));
                }
                _ => return Err(CallError::usage("pass exactly one of endpoint or descriptor_set")),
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
            "compress request messages: gzip, deflate or zstd (grpc-encoding); compressed replies always decode",
        ),
    ];
    call_opts.extend_from_slice(grpc_common);
    r.register(
        FnDesc::new("grpc.call", Effect::Sends)
            .takes_secrets()
            .doc("Calls a gRPC, gRPC-Web or Connect method with a JSON message (types from reflection or descriptor_set). Recorded as origin api (request and response bodies as sent); scope, pacer and budget apply. Returns {grpc_status, grpc_status_name, messages, trailers, x, …}.")
            .example("grpc.call(\"https://t:443\", \"acme.v1.Users/Get\", #{message: #{id: 7}})")
            .arg("endpoint", "string", "https://host:port")
            .arg("method", "string", "pkg.Service/Method")
            .returns("map")
            .opts(&call_opts),
        |cx: Cx, v| async move {
            let a = Args::new("grpc.call", &v);
            let endpoint = a.req_str("endpoint")?;
            let path = normalize_path(&a.req_str("method")?).map_err(CallError::usage)?;
            let wire = wire_of(&a)?;
            let metadata = header_pairs(&a)?;
            let compression = encoding_of(&a)?.unwrap_or(Compression::Identity);
            let timeout = timeout_of(&a)?;
            let message = a.get("message").filter(|m| !m.is_null()).cloned().unwrap_or_else(|| json!({}));
            // URL-prefix scope rules see the RPC path, not just the authority.
            let base = endpoint.trim_end_matches('/');
            let slash = if path.starts_with('/') { "" } else { "/" };
            crate::egress::check_url(&cx, &format!("{base}{slash}{path}"))?;
            let reflect = !a.bool("raw")? && a.str("descriptor_set").is_none();
            if reflect {
                check_reflection(&cx, base)?;
            }
            super::http::spend_async(&cx, 1).await?;
            let (rpool, host, _slot) = admit(&cx, &endpoint).await?;
            let mut conn = grpc_conn(&cx, &a, &endpoint, wire).await?;
            let pool = match (a.bool("raw")?, a.str("descriptor_set")) {
                (true, _) => None,
                (false, Some(path)) => Some(descriptor_pool(&cx, &path)?),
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
            .takes_secrets()
            .doc("The proto of a symbol (service, pkg.Svc/Method, message or enum), from server reflection or a descriptor set. Each reflection RPC is paced, counted against the budget and recorded (origin api). Returns {symbol, proto, schema}.")
            .arg("symbol", "string", "service, pkg.Svc/Method, message or enum")
            .returns("map")
            .opts(&describe_opts),
        |cx: Cx, v| async move {
            let a = Args::new("grpc.describe", &v);
            let symbol = a.req_str("symbol")?;
            let (pool, source) = match (a.str("endpoint"), a.str("descriptor_set")) {
                (None, Some(path)) => (descriptor_pool(&cx, &path)?, "descriptor_set"),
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
                    ));
                }
            };
            let proto = kage_api::grpc::schema::render(&pool, &symbol).map_err(CallError::usage)?;
            Ok(json!({"symbol": symbol, "proto": proto, "schema": source}))
        },
    );
    r.register(
        FnDesc::new("grpc.decode", Effect::Reads)
            .doc("Decodes a gRPC body (frames with their trailers, or one bare message) to JSON, without the network; typed with descriptor_set and message_type.")
            .returns("map")
            .opts(&[
                ("base64", "string", "the body, base64 (or gRPC-Web text)"),
                ("hex", "string", "the body, hex"),
                ("descriptor_set", "path", "schema file (inside the project)"),
                ("message_type", "string", "message type for a typed decode, e.g. acme.v1.Order"),
                ("bare", "bool", "one bare message even when it looks framed"),
                ("encoding", "string", "the body's grpc-encoding: gzip, deflate or zstd"),
            ]),
        |cx: Cx, v| async move {
            use base64::Engine as _;
            let a = Args::new("grpc.decode", &v);
            let raw = match (a.str("base64"), a.str("hex")) {
                (Some(b), None) => kage_api::grpc::frame::text_decode(b.as_bytes()).or_else(|_| {
                    base64::engine::general_purpose::STANDARD
                        .decode(b.trim())
                        .map_err(|e| CallError::usage(format!("invalid base64: {e}")))
                })?,
                (None, Some(h)) => {
                    let clean: String = h.chars().filter(|c| !c.is_whitespace()).collect();
                    hex::decode(clean.trim_start_matches("0x"))
                        .map_err(|e| CallError::usage(format!("invalid hex: {e}")))?
                }
                _ => return Err(CallError::usage("one of base64 or hex is required")),
            };
            let pool = match (a.str("descriptor_set"), a.str("message_type")) {
                (Some(path), _) => Some(descriptor_pool(&cx, &path)?),
                (None, Some(_)) => return Err(CallError::usage("message_type requires descriptor_set")),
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
            "candidate names, one per line (inside the project)",
        ),
        ("words", "array", "extra candidate names"),
        ("max_requests", "int", "request cap (default 300)"),
        (
            "max_depth",
            "int",
            "levels below the root types (default 2)",
        ),
    ];
    recover_opts.extend_from_slice(common);
    r.register(
        FnDesc::new("graphql.recover", Effect::Sends)
            .takes_secrets()
            .doc("Recovers the schema from field suggestions when introspection is off (each probe sent as the session: recorded, scope, pacer and budget apply). Returns {roots, requests_used, complete, fields_found, types, sdl, error}.")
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
                return Err(CallError::usage("wordlist or words is required"));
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
                .map_err(CallError::runtime)?;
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

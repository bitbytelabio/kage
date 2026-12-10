//! GraphQL and gRPC through the daemon: every request is checked against the egress policy,
//! paced, counted against the session's budget and recorded (origin `api`), unlike the
//! standalone `kage graphql` / `kage grpc` tools.

use std::future::Future;
use std::pin::Pin;
use std::str::FromStr as _;
use std::time::Duration;

use kage_api::graphql::{GqlTransport, Operation, build_request, send};
use kage_api::grpc::reflection::{Reflector, reflection_symbol};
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
            };
            let (r, _, _) = send_draft(&self.cx, draft, opts)
                .await
                .map_err(|e| format!("{}: {}", e.code, e.message))?;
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
    let cfg = ClientConfig {
        resolve,
        timeout: timeout_of(a)?,
        verify_certificates: cx.d.traffic.upstream_tls().verifies(),
    };
    Connection::open(&cfg, endpoint, version)
        .await
        .map_err(CallError::runtime)
}

fn wire_of(a: &Args<'_>) -> Result<Wire, CallError> {
    Wire::from_str(&a.str_or("wire", "grpc")).map_err(CallError::usage)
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
            .doc("Sends one GraphQL operation as the session (recorded, origin api; scope, pacer and budget apply). Returns {status, data, errors, x}.")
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
            Ok(json!({"status": reply.status, "data": data, "errors": reply.errors, "errors_truncated": reply.errors_truncated, "truncated": reply.truncated}))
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
    r.register(
        FnDesc::new("grpc.ls", Effect::Sends)
            .doc("Services and methods through server reflection.")
            .arg("endpoint", "string", "https://host:port")
            .returns("map")
            .opts(grpc_common),
        |cx: Cx, v| async move {
            let a = Args::new("grpc.ls", &v);
            let endpoint = a.req_str("endpoint")?;
            let wire = wire_of(&a)?;
            let metadata = header_pairs(&a)?;
            spend(&cx, 1)?;
            let mut conn = grpc_conn(&cx, &a, &endpoint, wire).await?;
            let mut refl = Reflector::new(&endpoint, wire, &metadata, timeout_of(&a)?);
            let names = refl
                .list_services(&mut conn)
                .await
                .map_err(CallError::runtime)?;
            let mut services = Vec::with_capacity(names.len());
            for name in names.iter().take(50) {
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
            Ok(json!({"services": services}))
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
    ];
    call_opts.extend_from_slice(grpc_common);
    r.register(
        FnDesc::new("grpc.call", Effect::Sends)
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
            let timeout = timeout_of(&a)?;
            let message = a.get("message").filter(|m| !m.is_null()).cloned().unwrap_or_else(|| json!({}));
            spend(&cx, 1)?;
            let mut conn = grpc_conn(&cx, &a, &endpoint, wire).await?;
            let pool = match (a.bool("raw")?, a.str("descriptor_set")) {
                (true, _) => None,
                (false, Some(path)) => {
                    let bytes = std::fs::read(&path).map_err(|e| CallError::not_found(format!("{path}: {e}")))?;
                    Some(kage_api::grpc::schema::pool_from_file(&bytes).map_err(CallError::usage)?)
                }
                (false, None) => {
                    let mut refl = Reflector::new(&endpoint, wire, &metadata, timeout);
                    Some(
                        refl.pool_for_symbols(&mut conn, &[reflection_symbol(&path).to_owned()])
                            .await
                            .map_err(|e| CallError::runtime(e).with_hint("no server reflection? pass descriptor_set, or raw=true"))?,
                    )
                }
            };
            if let Ok(u) = url::Url::parse(&endpoint) {
                let rps = cx.d.config.get().pacer.rps.unwrap_or(10.0);
                cx.d.pacer.acquire(u.host_str().unwrap_or_default(), rps).await;
            }
            let done = call_json(&mut conn, &endpoint, wire, &path, &metadata, timeout, pool.as_ref(), &message)
                .await
                .map_err(CallError::runtime)?;
            let res = &done.result;
            let mut response_headers = res.headers.clone();
            response_headers.extend(res.trailers.iter().cloned());
            let d = cx.d.clone();
            let raw = RawExchange {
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
            };
            let x = tokio::task::spawn_blocking(move || d.traffic.record_raw(raw))
                .await
                .map_err(|e| CallError::runtime(e.to_string()))?
                .map_err(proxy_err)?;
            let mut out = done.view;
            out["x"] = json!(Handle::new(Kind::Exchange, x).to_string());
            Ok(out)
        },
    );
}

//! `kage grpc`: schema-driven and raw calls to gRPC, gRPC-Web and Connect services.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kage_api::grpc::frame;
use kage_api::grpc::reflection::Reflector;
use kage_api::grpc::schema;
use kage_api::grpc::schema::DescriptorPool;
use kage_api::grpc::{CallResult, Wire, call, status_name};
use kage_api::http::{ClientConfig, Connection};
use kage_api::protobuf;
use serde_json::{Value, json};

const MAX_LISTED_SERVICES: usize = 20;

#[derive(clap::Args)]
pub(crate) struct GrpcArgs {
    /// ENDPOINT, e.g. https://host:443 (needed by list, describe and call).
    #[arg(value_name = "ENDPOINT")]
    endpoint: Option<String>,
    #[command(subcommand)]
    cmd: GrpcCmd,
    /// Transport: grpc, grpc-web, grpc-web-text or connect.
    #[arg(long, global = true, default_value = "grpc")]
    wire: String,
    /// Request header or metadata as `NAME: VALUE` (repeatable).
    #[arg(
        short = 'H',
        long = "header",
        global = true,
        value_name = "NAME: VALUE"
    )]
    headers: Vec<String>,
    /// Request timeout in seconds.
    #[arg(long, global = true, default_value_t = 30)]
    timeout: u64,
    /// Verify the server certificate (off: pentest targets use self-signed ones).
    #[arg(long, global = true)]
    verify_certificates: bool,
}

#[derive(clap::Subcommand)]
enum GrpcCmd {
    /// List services and their methods through server reflection.
    List,
    /// Print the proto of a symbol: service, `pkg.Svc/Method`, message or enum.
    Describe { symbol: String },
    /// Call METHOD; the request is a JSON message (an array sends one message per element).
    Call {
        method: String,
        /// Request JSON, defaults to `{}` (like the tools' `message`; `--data` is the global
        /// capture directory).
        #[arg(long = "json", value_name = "JSON")]
        json: Option<String>,
        /// Schema-less: JSON keyed by field number.
        #[arg(long)]
        raw: bool,
        /// Descriptor set: a binary `FileDescriptorSet` or base64 `FileDescriptorProto` lines.
        #[arg(long)]
        descriptor_set: Option<PathBuf>,
    },
    /// Decode a framed gRPC body (or a bare message with --bare) to JSON.
    Decode {
        #[arg(long)]
        base64: Option<String>,
        #[arg(long)]
        hex: Option<String>,
        /// Descriptor set for a schema-driven decode.
        #[arg(long)]
        descriptor_set: Option<PathBuf>,
        /// Message type of a bare message, e.g. `acme.v1.Order`.
        #[arg(long)]
        message_type: Option<String>,
        /// Read the input as one bare message instead of a framed body.
        #[arg(long)]
        bare: bool,
    },
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// A schema and where it came from.
struct Schema {
    pool: schema::DescriptorPool,
    source: &'static str,
}

pub(crate) async fn run(args: GrpcArgs) -> CliResult {
    let wire = Wire::from_str(&args.wire)?;
    let metadata = parse_headers(&args.headers)?;
    let timeout = Duration::from_secs(args.timeout.clamp(1, 3600));
    let endpoint = args.endpoint.clone().unwrap_or_default();
    if args.cmd.needs_endpoint() && endpoint.is_empty() {
        return Err("an ENDPOINT is required for this action".into());
    }
    let cfg = ClientConfig {
        resolve: None,
        timeout,
        verify_certificates: args.verify_certificates,
    };
    match args.cmd {
        GrpcCmd::Decode {
            base64,
            hex,
            descriptor_set,
            message_type,
            bare,
        } => {
            let raw = match (&base64, &hex) {
                (Some(b), None) => STANDARD
                    .decode(b.trim())
                    .map_err(|e| format!("invalid base64: {e}"))?,
                (None, Some(h)) => {
                    let clean: String = h.chars().filter(|c| !c.is_whitespace()).collect();
                    let clean = clean.trim_start_matches("0x");
                    hex::decode(clean).map_err(|e| format!("invalid hex: {e}"))?
                }
                _ => return Err("one of --base64 or --hex is required".into()),
            };
            let pool = match &descriptor_set {
                Some(p) => Some(pool_file(p)?),
                None => None,
            };
            let out = decode_body(&raw, bare, pool.as_ref(), message_type.as_deref());
            print_json(&out)?;
            Ok(())
        }
        _ => {
            let mut conn = Connection::open(&cfg, &endpoint, wire.http_version())
                .await
                .map_err(str_err)?;
            match args.cmd {
                GrpcCmd::List => {
                    let mut refl = Reflector::new(&endpoint, wire, &metadata, timeout);
                    let services = refl.list_services(&mut conn).await.map_err(str_err)?;
                    let mut out = Vec::new();
                    for (i, name) in services.iter().enumerate() {
                        let mut entry = json!({ "name": name });
                        if i < MAX_LISTED_SERVICES
                            && let Ok(pool) = refl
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
                        out.push(entry);
                    }
                    print_json(&json!({ "services": out }))?;
                }
                GrpcCmd::Describe { symbol } => {
                    let schema = load_schema(
                        &mut conn,
                        &endpoint,
                        wire,
                        &metadata,
                        timeout,
                        None,
                        Some(&symbol),
                    )
                    .await?;
                    let proto = schema::render(&schema.pool, &symbol).map_err(str_err)?;
                    print_json(
                        &json!({ "symbol": symbol, "proto": proto, "schema": schema.source }),
                    )?;
                }
                GrpcCmd::Call {
                    method,
                    json: data,
                    raw,
                    descriptor_set,
                } => {
                    let service = method
                        .trim_start_matches('/')
                        .split('/')
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let pool = match (&descriptor_set, raw) {
                        (Some(p), _) => Some(Schema {
                            pool: pool_file(p)?,
                            source: "descriptor_set",
                        }),
                        (None, true) => None,
                        (None, false) => Some(
                            load_schema(
                                &mut conn,
                                &endpoint,
                                wire,
                                &metadata,
                                timeout,
                                None,
                                Some(&service),
                            )
                            .await?,
                        ),
                    };
                    let request = data.as_deref().unwrap_or("{}");
                    let value: Value = serde_json::from_str(request)
                        .map_err(|e| format!("--data is not JSON: {e}"))?;
                    let items: Vec<Value> = match value {
                        Value::Array(v) => v,
                        other => vec![other],
                    };
                    let (messages, schema_source) = match &pool {
                        Some(s) => {
                            let m = schema::method(&s.pool, &method).map_err(str_err)?;
                            let input = m.input().full_name().to_owned();
                            let mut out = Vec::with_capacity(items.len());
                            for item in &items {
                                out.push(
                                    schema::encode_json(&s.pool, &input, item).map_err(str_err)?,
                                );
                            }
                            (out, s.source)
                        }
                        None => {
                            let mut out = Vec::with_capacity(items.len());
                            for item in &items {
                                out.push(protobuf::encode(item).map_err(str_err)?);
                            }
                            (out, "raw")
                        }
                    };
                    let started = Instant::now();
                    let res = call(
                        &mut conn, &endpoint, wire, &method, &metadata, &messages, timeout,
                    )
                    .await
                    .map_err(str_err)?;
                    let duration_ms = started.elapsed().as_millis() as u64;
                    let decoded = decode_messages(&res, pool.as_ref(), &method);
                    print_json(&json!({
                        "action": "call",
                        "endpoint": endpoint,
                        "path": kage_api::grpc::normalize_path(&method).map_err(str_err)?,
                        "transport": wire.name(),
                        "schema": schema_source,
                        "http_status": res.http_status,
                        "grpc_status": res.grpc_status,
                        "grpc_status_name": res.grpc_status.map(status_name),
                        "grpc_message": res.grpc_message,
                        "headers": res.headers,
                        "trailers": res.trailers,
                        "messages": decoded,
                        "messages_truncated": false,
                        "decode_error": res.decode_error,
                        "duration_ms": duration_ms,
                    }))?;
                }
                GrpcCmd::Decode { .. } => unreachable!("handled above"),
            }
            Ok(())
        }
    }
}

impl GrpcCmd {
    fn needs_endpoint(&self) -> bool {
        !matches!(self, Self::Decode { .. })
    }
}

fn str_err(e: String) -> Box<dyn std::error::Error> {
    e.into()
}

fn print_json(v: &Value) -> CliResult {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>, String> {
    raw.iter()
        .map(|h| {
            let (k, v) = h
                .split_once(':')
                .ok_or_else(|| format!("header {h} must look like `NAME: VALUE`"))?;
            Ok((k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect()
}

fn pool_file(path: &Path) -> Result<DescriptorPool, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    schema::pool_from_file(&bytes).map_err(str_err)
}

#[allow(clippy::too_many_arguments)]
async fn load_schema(
    conn: &mut Connection,
    endpoint: &str,
    wire: Wire,
    metadata: &[(String, String)],
    timeout: Duration,
    descriptor_set: Option<&Path>,
    symbol: Option<&str>,
) -> Result<Schema, Box<dyn std::error::Error>> {
    if let Some(p) = descriptor_set {
        return Ok(Schema {
            pool: pool_file(p)?,
            source: "descriptor_set",
        });
    }
    let symbol = symbol.ok_or("a symbol is needed for reflection")?;
    let mut refl = Reflector::new(endpoint, wire, metadata, timeout);
    let pool = refl
        .pool_for_symbols(conn, &[symbol.to_owned()])
        .await
        .map_err(str_err)?;
    Ok(Schema {
        pool,
        source: "reflection",
    })
}

/// Response messages as JSON, or `$error`/`$hex` placeholders for messages that do not fit.
fn decode_messages(res: &CallResult, pool: Option<&Schema>, method: &str) -> Vec<Value> {
    let output = pool.and_then(|s| {
        let m = schema::method(&s.pool, method).ok()?;
        Some((s.pool.clone(), m.output().full_name().to_owned()))
    });
    res.messages
        .iter()
        .map(|m| match &output {
            Some((pool, name)) => schema::decode_json(pool, name, m).unwrap_or_else(
                |e| json!({ "$error": e, "$hex": hex::encode(&m[..m.len().min(256)]) }),
            ),
            None => protobuf::decode(m).unwrap_or_else(
                |e| json!({ "$error": e, "$hex": hex::encode(&m[..m.len().min(256)]) }),
            ),
        })
        .collect()
}

/// Decodes a captured gRPC body: framed by default, a bare message with `bare`; frames are
/// detected automatically when they cover the whole input.
fn decode_body(
    raw: &[u8],
    bare: bool,
    pool: Option<&DescriptorPool>,
    message_type: Option<&str>,
) -> Value {
    let frames = !bare && looks_framed(raw);
    let mut messages = Vec::new();
    let mut trailers: BTreeMap<String, String> = BTreeMap::new();
    if frames {
        match frame::decode_frames(raw) {
            Ok((msgs, trailer_pairs)) => {
                messages = msgs;
                trailers = trailer_pairs.into_iter().collect();
            }
            Err(e) => return json!({ "error": e }),
        }
    } else {
        messages.push(raw.to_vec());
    }
    let decoded: Vec<Value> = messages
        .iter()
        .map(|m| match (pool, message_type) {
            (Some(p), Some(t)) => schema::decode_json(p, t, m).unwrap_or_else(
                |e| json!({ "$error": e, "$hex": hex::encode(&m[..m.len().min(256)]) }),
            ),
            _ => protobuf::decode(m).unwrap_or_else(
                |e| json!({ "$error": e, "$hex": hex::encode(&m[..m.len().min(256)]) }),
            ),
        })
        .collect();
    let mut out = json!({ "framed": frames, "messages": decoded });
    if !trailers.is_empty() {
        out["trailers"] = json!(trailers);
        if let Some(s) = trailers.get("grpc-status")
            && let Ok(code) = s.trim().parse::<i32>()
        {
            out["grpc_status"] = json!(code);
            out["grpc_status_name"] = json!(status_name(code));
        }
        if let Some(m) = trailers.get("grpc-message") {
            out["grpc_message"] = json!(m);
        }
    }
    out
}

/// Whether `raw` is exactly a sequence of gRPC frames.
fn looks_framed(raw: &[u8]) -> bool {
    if raw.len() < 5 {
        return false;
    }
    let mut i = 0;
    let mut count = 0;
    while i + 5 <= raw.len() {
        let flag = raw[i];
        if flag != 0 && flag != 0x80 {
            return false;
        }
        let len = u32::from_be_bytes([raw[i + 1], raw[i + 2], raw[i + 3], raw[i + 4]]) as usize;
        i += 5 + len;
        if i > raw.len() {
            return false;
        }
        count += 1;
    }
    count > 0 && i == raw.len()
}

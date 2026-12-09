//! `kage grpc`: list, describe and call gRPC, gRPC-Web and Connect services, and decode
//! captured gRPC bodies.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kage_api::grpc::frame;
use kage_api::grpc::reflection::{Reflector, reflection_symbol};
use kage_api::grpc::schema::{self, DescriptorPool};
use kage_api::grpc::{Wire, call, normalize_path, status_name};
use kage_api::http::{ClientConfig, Connection};
use kage_api::protobuf;
use serde_json::{Value, json};

const MAX_LISTED_SERVICES: usize = 20;

#[derive(clap::Args)]
pub(crate) struct GrpcArgs {
    /// ENDPOINT, e.g. https://host:443 (list, call, and describe without --descriptor-set).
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
    /// Send over HTTP/3 (QUIC; https endpoints only) instead of the wire's default version.
    #[arg(long, global = true)]
    http3: bool,
    /// Verify the server certificate (off: pentest targets use self-signed ones).
    #[arg(long, global = true)]
    verify_certificates: bool,
    /// Schema instead of reflection: a binary FileDescriptorSet or base64 FileDescriptorProto
    /// lines (protobuf-es `fileDesc("...")` strings).
    #[arg(long, global = true, value_name = "FILE")]
    descriptor_set: Option<PathBuf>,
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
        /// Request JSON, defaults to `{}` (the global `--data` is the capture directory).
        #[arg(long = "json", value_name = "JSON")]
        json: Option<String>,
        /// Schema-less: JSON keyed by field number.
        #[arg(long)]
        raw: bool,
    },
    /// Decode a gRPC body (frames, or one bare message) to JSON, without the network.
    Decode {
        #[arg(long)]
        base64: Option<String>,
        #[arg(long)]
        hex: Option<String>,
        /// Message type for a schema-driven decode with --descriptor-set, e.g. `acme.v1.Order`.
        #[arg(long)]
        message_type: Option<String>,
        /// Read the input as one bare message even when it looks framed.
        #[arg(long)]
        bare: bool,
    },
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// Prints the result as pretty JSON; an error prints `{"error": ...}` and exits 1.
pub(crate) async fn run(args: GrpcArgs) -> CliResult {
    match exec(args).await {
        Ok(out) => {
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Err(e) => {
            println!("{}", serde_json::to_string_pretty(&json!({ "error": e }))?);
            Err(e.into())
        }
    }
}

/// A schema and where it came from.
struct Schema {
    pool: DescriptorPool,
    source: &'static str,
}

/// What every network action shares.
struct Target {
    endpoint: String,
    wire: Wire,
    metadata: Vec<(String, String)>,
    timeout: Duration,
    conn: Connection,
}

impl Target {
    async fn reflect(&mut self, symbol: &str) -> Result<Schema, String> {
        let mut refl = Reflector::new(&self.endpoint, self.wire, &self.metadata, self.timeout);
        let pool = refl
            .pool_for_symbols(&mut self.conn, &[reflection_symbol(symbol).to_owned()])
            .await?;
        Ok(Schema {
            pool,
            source: "reflection",
        })
    }
}

async fn exec(args: GrpcArgs) -> Result<Value, String> {
    let wire = Wire::from_str(&args.wire)?;
    let metadata = parse_headers(&args.headers)?;
    let timeout = Duration::from_secs(args.timeout.clamp(1, 3600));
    let file_schema = match &args.descriptor_set {
        Some(path) => Some(Schema {
            pool: pool_file(path)?,
            source: "descriptor_set",
        }),
        None => None,
    };
    let needs_network = match &args.cmd {
        GrpcCmd::Decode { .. } => false,
        GrpcCmd::Describe { .. } => file_schema.is_none(),
        GrpcCmd::List | GrpcCmd::Call { .. } => true,
    };
    let mut target = if needs_network {
        let endpoint = args
            .endpoint
            .clone()
            .ok_or("an ENDPOINT is required for this action")?;
        let cfg = ClientConfig {
            resolve: None,
            timeout,
            verify_certificates: args.verify_certificates,
        };
        let version = if args.http3 {
            kage_api::http::Version::Http3
        } else {
            wire.http_version()
        };
        let conn = Connection::open(&cfg, &endpoint, version).await?;
        Some(Target {
            endpoint,
            wire,
            metadata,
            timeout,
            conn,
        })
    } else {
        None
    };
    match (args.cmd, target.as_mut()) {
        (
            GrpcCmd::Decode {
                base64,
                hex,
                message_type,
                bare,
            },
            _,
        ) => {
            let raw = match (&base64, &hex) {
                (Some(b), None) => frame::text_decode(b.as_bytes()).or_else(|_| {
                    STANDARD
                        .decode(b.trim())
                        .map_err(|e| format!("invalid base64: {e}"))
                })?,
                (None, Some(h)) => {
                    let clean: String = h.chars().filter(|c| !c.is_whitespace()).collect();
                    hex::decode(clean.trim_start_matches("0x"))
                        .map_err(|e| format!("invalid hex: {e}"))?
                }
                _ => return Err("one of --base64 or --hex is required".into()),
            };
            let typed = match (&file_schema, message_type.as_deref()) {
                (Some(s), Some(t)) => Some((&s.pool, t)),
                (None, Some(_)) => {
                    return Err("--message-type requires --descriptor-set".into());
                }
                _ => None,
            };
            decode_body(&raw, bare, typed)
        }
        (GrpcCmd::Describe { symbol }, t) => {
            let schema = match (file_schema, t) {
                (Some(s), _) => s,
                (None, Some(t)) => t.reflect(&symbol).await?,
                (None, None) => unreachable!("describe without a descriptor set connects"),
            };
            let proto = schema::render(&schema.pool, &symbol)?;
            Ok(json!({ "symbol": symbol, "proto": proto, "schema": schema.source }))
        }
        (GrpcCmd::List, Some(t)) => {
            let mut refl = Reflector::new(&t.endpoint, t.wire, &t.metadata, t.timeout);
            let names = refl.list_services(&mut t.conn).await?;
            let mut services = Vec::with_capacity(names.len());
            for (i, name) in names.iter().enumerate() {
                let mut entry = json!({ "name": name });
                if i < MAX_LISTED_SERVICES
                    && let Ok(pool) = refl
                        .pool_for_symbols(&mut t.conn, std::slice::from_ref(name))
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
            Ok(json!({ "services": services }))
        }
        (GrpcCmd::Call { method, json, raw }, Some(t)) => {
            let path = normalize_path(&method)?;
            let schema = match (raw, file_schema) {
                (true, _) => None,
                (false, Some(s)) => Some(s),
                (false, None) => Some(t.reflect(&path).await?),
            };
            let value: Value = serde_json::from_str(json.as_deref().unwrap_or("{}"))
                .map_err(|e| format!("--json is not JSON: {e}"))?;
            let items = match value {
                Value::Array(v) => v,
                other => vec![other],
            };
            let methods = match &schema {
                Some(s) => {
                    let m = schema::method(&s.pool, &path)?;
                    Some((
                        m.input().full_name().to_owned(),
                        m.output().full_name().to_owned(),
                    ))
                }
                None => None,
            };
            let mut messages = Vec::with_capacity(items.len());
            for item in &items {
                messages.push(match (&schema, &methods) {
                    (Some(s), Some((input, _))) => schema::encode_json(&s.pool, input, item)?,
                    _ => protobuf::encode(item)?,
                });
            }
            let started = Instant::now();
            let res = call(
                &mut t.conn,
                &t.endpoint,
                t.wire,
                &path,
                &t.metadata,
                &messages,
                t.timeout,
            )
            .await?;
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let typed = match (&schema, &methods) {
                (Some(s), Some((_, output))) => Some((&s.pool, output.as_str())),
                _ => None,
            };
            let decoded: Vec<Value> = res
                .messages
                .iter()
                .map(|m| schema::message_json(typed, m))
                .collect();
            Ok(json!({
                "action": "call",
                "endpoint": t.endpoint,
                "path": path,
                "transport": t.wire.name(),
                "schema": schema.as_ref().map_or("raw", |s| s.source),
                "http_status": res.http_status,
                "grpc_status": res.grpc_status,
                "grpc_status_name": res.grpc_status.map(status_name),
                "grpc_message": res.grpc_message,
                "headers": res.headers,
                "trailers": res.trailers,
                "messages": decoded,
                "decode_error": res.decode_error,
                "duration_ms": duration_ms,
            }))
        }
        (GrpcCmd::List | GrpcCmd::Call { .. }, None) => {
            unreachable!("list and call always connect")
        }
    }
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

fn pool_file(path: &Path) -> Result<DescriptorPool, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    schema::pool_from_file(&bytes)
}

/// Decodes a captured body: gRPC frames (data and gRPC-Web trailers) when they cover the whole
/// input, else one bare message.
fn decode_body(
    raw: &[u8],
    bare: bool,
    typed: Option<(&DescriptorPool, &str)>,
) -> Result<Value, String> {
    let framed = !bare && frame::is_framed(raw);
    let (messages, trailer_pairs) = if framed {
        frame::decode_frames(raw)?
    } else {
        (vec![raw.to_vec()], Vec::new())
    };
    let decoded: Vec<Value> = messages
        .iter()
        .map(|m| schema::message_json(typed, m))
        .collect();
    let mut out = json!({ "framed": framed, "messages": decoded });
    if !trailer_pairs.is_empty() {
        let trailers: BTreeMap<String, String> = trailer_pairs.into_iter().collect();
        if let Some(code) = trailers
            .get("grpc-status")
            .and_then(|s| s.trim().parse::<i32>().ok())
        {
            out["grpc_status"] = json!(code);
            out["grpc_status_name"] = json!(status_name(code));
        }
        out["trailers"] = json!(trailers);
    }
    Ok(out)
}

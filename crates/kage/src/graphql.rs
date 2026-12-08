//! `kage graphql`: introspection, engine fingerprinting, schema recovery and query calls.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, Instant};

use kage_api::graphql::fingerprint::fingerprint;
use kage_api::graphql::introspection::{introspect, summarize, to_sdl};
use kage_api::graphql::recover::{RecoverConfig, recover};
use kage_api::graphql::{GqlTransport, Operation, build_request, has_mutation, send};
use kage_api::http::{ClientConfig, ClientTransport, Version};
use serde_json::{Value, json};

const MAX_BODY: usize = 16 << 20;

#[derive(clap::Args)]
pub(crate) struct GraphqlArgs {
    /// GraphQL endpoint URL.
    #[arg(value_name = "URL")]
    url: String,
    #[command(subcommand)]
    cmd: GraphqlCmd,
    /// Request header as `NAME: VALUE` (repeatable).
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
    /// Verify the server certificate (off by default).
    #[arg(long, global = true)]
    verify_certificates: bool,
}

#[derive(clap::Subcommand)]
enum GraphqlCmd {
    /// Run the introspection query, with bypass variants when it is blocked.
    Introspect,
    /// Identify the engine from its validation error messages.
    Fingerprint,
    /// Send one operation.
    Query {
        #[arg(long)]
        query: String,
        /// JSON object of variables.
        #[arg(long)]
        variables: Option<String>,
        #[arg(long)]
        operation_name: Option<String>,
        /// post-json, get, post-form or batch.
        #[arg(long, default_value = "post-json")]
        transport: String,
    },
    /// Recover the schema from field suggestions when introspection is off.
    Recover {
        /// Wordlist file, one candidate name per line.
        #[arg(long)]
        wordlist: Option<PathBuf>,
        /// Extra candidate names (repeatable).
        #[arg(long = "word", value_name = "NAME")]
        words: Vec<String>,
        #[arg(long, default_value_t = 300)]
        max_requests: usize,
        #[arg(long, default_value_t = 2)]
        max_depth: usize,
    },
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

pub(crate) async fn run(args: GraphqlArgs) -> CliResult {
    let headers = parse_headers(&args.headers)?;
    let timeout = Duration::from_secs(args.timeout.clamp(1, 600));
    let cfg = ClientConfig {
        resolve: None,
        timeout,
        verify_certificates: args.verify_certificates,
    };
    // GraphQL is carried over HTTP/1.1 so the transport works against every endpoint.
    let t = ClientTransport::new(cfg, Version::Http1, MAX_BODY);
    let url = &args.url;
    match args.cmd {
        GraphqlCmd::Introspect => {
            let out = introspect(&t, url, &headers).await?;
            let (sdl, summary) = match &out.schema {
                Some(s) => (to_sdl(s), json!(summarize(s))),
                None => (String::new(), Value::Null),
            };
            print_json(&json!({
                "ok": out.schema.is_some() || out.used.as_ref().is_some_and(|u| u.tier == "probe"),
                "used": out.used,
                "attempts": out.attempts,
                "summary": summary,
                "sdl": sdl,
            }))?;
        }
        GraphqlCmd::Fingerprint => {
            let out = fingerprint(&t, url, &headers).await?;
            print_json(&json!(out))?;
        }
        GraphqlCmd::Query {
            query,
            variables,
            operation_name,
            transport,
        } => {
            let t2 = GqlTransport::from_str(&transport)?;
            let vars = match &variables {
                Some(v) => Some(
                    serde_json::from_str(v).map_err(|e| format!("--variables is not JSON: {e}"))?,
                ),
                None => None,
            };
            let op = Operation {
                query: query.clone(),
                variables: vars,
                operation_name,
            };
            let req = build_request(url, &headers, t2, &[op])?;
            let started = Instant::now();
            let reply = send(&t, req).await?;
            let duration_ms = started.elapsed().as_millis() as u64;
            print_json(&json!({
                "status": reply.status,
                "duration_ms": duration_ms,
                "data_present": reply.data_present,
                "mutation": has_mutation(&query),
                "errors": reply.errors.iter().take(20).collect::<Vec<_>>(),
                "response": reply.json,
                "response_truncated": reply.truncated,
            }))?;
        }
        GraphqlCmd::Recover {
            wordlist,
            words,
            max_requests,
            max_depth,
        } => {
            let mut candidates = words;
            if let Some(p) = &wordlist {
                let text = std::fs::read_to_string(p)?;
                candidates.extend(text.lines().map(|l| l.trim().to_owned()));
            }
            if candidates.is_empty() {
                return Err("--wordlist or --word is required".into());
            }
            let names = sanitize(candidates);
            let cfg = RecoverConfig {
                candidates: names,
                max_requests,
                max_depth,
                ..RecoverConfig::default()
            };
            let out = recover(&t, url, &headers, &cfg).await?;
            print_json(&json!({
                "roots": out.roots,
                "requests_used": out.requests_used,
                "complete": out.complete,
                "fields_found": out.fields_found(),
                "types": out.types,
                "sdl": out.to_sdl(),
                "error": out.error,
            }))?;
        }
    }
    Ok(())
}

/// Keeps valid GraphQL names, lowercased and deduplicated in first-seen order.
fn sanitize(names: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in names {
        let n = n.trim();
        let ok = !n.is_empty()
            && (n.starts_with('_') || n.starts_with(|c: char| c.is_ascii_alphabetic()))
            && n.chars().all(|c| c == '_' || c.is_ascii_alphanumeric());
        if ok && !out.iter().any(|x| x == n) {
            out.push(n.to_owned());
        }
    }
    out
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

fn print_json(v: &Value) -> CliResult {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

//! `kage oast`: watch out-of-band interactions on an Interactsh server.

use std::path::PathBuf;
use std::time::Duration;

use kage_oast::{
    Config, Deployment, Endpoint, IdLengths, PUBLIC_POOL, PollBatch, ServerCheck, Session,
    UploadFile, check_server, detect_lengths, is_known_public_server,
};

#[derive(clap::Args)]
pub(crate) struct OastArgs {
    /// Interactsh server: host (https implied) or http(s)://host[:port]. Without it,
    /// --allow-public-server uses the public pool (oast.pro, oast.live, …).
    #[arg(long, env = "INTERACTSH_SERVER")]
    server: Option<String>,
    /// Token sent as the Authorization header.
    #[arg(long, env = "INTERACTSH_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// Seconds between polls (1..=3600).
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=3600))]
    poll_interval: u64,
    /// Proxy URL every request goes through (http, https, socks5).
    #[arg(long)]
    proxy: Option<String>,
    /// Who operates the server. Known public services are always `public`.
    #[arg(long, default_value = "self-hosted", value_parser = parse_deployment)]
    deployment: Deployment,
    /// Required for a public (third-party) server: its operator can read every
    /// callback, source IP and payload. Has no environment variable on purpose.
    #[arg(long)]
    allow_public_server: bool,
    /// Print probes and interactions as JSON lines.
    #[arg(long)]
    pub(crate) json: bool,
    /// Stop after this many seconds instead of waiting for Ctrl-C.
    #[arg(long)]
    duration: Option<u64>,
    /// More payload domains of the server (repeatable, also comma-separated).
    #[arg(long, value_delimiter = ',')]
    domain: Vec<String>,
    /// Correlation id length of the server (alias: --cidl). Pass both lengths, or neither
    /// to measure a self-hosted server.
    #[arg(long, alias = "cidl")]
    correlation_id_length: Option<usize>,
    /// Nonce length of the server (alias: --cidn). Pass both lengths, or neither to measure a
    /// self-hosted server.
    #[arg(long, alias = "cidn")]
    correlation_id_nonce_length: Option<usize>,
    /// Payloads to print, spread over the server's domains.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..))]
    number: u64,
    /// Upload a local file to the server and print its URLs (repeatable).
    #[arg(long, value_name = "PATH")]
    host_file: Vec<PathBuf>,
    /// Check the server end to end, print the result and exit (exit code 1 when it fails).
    #[arg(long)]
    check: bool,
}

fn parse_deployment(s: &str) -> Result<Deployment, String> {
    s.parse()
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

fn explicit_lengths(args: &OastArgs) -> Result<Option<IdLengths>, String> {
    match (
        args.correlation_id_length,
        args.correlation_id_nonce_length,
    ) {
        (None, None) => Ok(None),
        (Some(correlation), Some(nonce)) => IdLengths::new(correlation, nonce)
            .map(Some)
            .map_err(|e| format!("id lengths: {e}")),
        _ => Err(
            "pass both --correlation-id-length and --correlation-id-nonce-length, or neither to measure the server"
                .into(),
        ),
    }
}

/// The servers to try, in order: `--server` alone, else (with `--allow-public-server`) the
/// public pool. Public servers are refused without the per-run opt-in, before any connection.
fn checked_configs(args: &OastArgs, lengths: Option<IdLengths>) -> Result<Vec<Config>, String> {
    let proxy = args.proxy.clone().filter(|p| !p.trim().is_empty());
    let configure = |mut cfg: Config| {
        cfg.domains = args.domain.clone();
        if let Some(lengths) = lengths {
            cfg.lengths = lengths;
        }
        cfg.proxy = proxy.clone();
        cfg
    };
    let Some(server) = args
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        if !args.allow_public_server {
            return Err(format!(
                "no --server: pass a self-hosted server, or --allow-public-server to use the public pool ({})",
                PUBLIC_POOL.join(", ")
            ));
        }
        // The token belongs to a self-hosted server: never sent to the public pool.
        return Ok(PUBLIC_POOL
            .iter()
            .map(|h| configure(Config::new(*h)))
            .collect());
    };
    let endpoint = Endpoint::parse(server).map_err(|e| e.to_string())?;
    let public = args.deployment == Deployment::Public || is_known_public_server(&endpoint.host);
    if public && !args.allow_public_server {
        return Err(format!(
            "{} is a public Interactsh server: its operator can see callback contents, \
             source IPs and any sensitive data. Pass --allow-public-server to use it for this run",
            endpoint.host
        ));
    }
    let mut cfg = Config::new(server);
    cfg.token = args.token.clone().filter(|t| !t.trim().is_empty());
    cfg = configure(cfg);
    Ok(vec![cfg])
}

fn is_public(args: &OastArgs, cfg: &Config) -> bool {
    if args.server.is_none() {
        return true;
    }
    match Endpoint::parse(&cfg.server) {
        Ok(ep) => args.deployment == Deployment::Public || is_known_public_server(&ep.host),
        Err(_) => false,
    }
}

/// Measures the id lengths of a self-hosted server unless they were given; a failed
/// measurement falls back to the defaults with a note on stderr.
async fn measure_configs(cfgs: &mut [Config], args: &OastArgs, explicit: bool) {
    if explicit {
        return;
    }
    for cfg in cfgs {
        if is_public(args, cfg) {
            continue;
        }
        match detect_lengths(cfg).await {
            Ok(lengths) => cfg.lengths = lengths,
            Err(e) => eprintln!(
                "kage: could not measure id lengths on {}: {e}; using defaults {}/{}",
                cfg.server, cfg.lengths.correlation, cfg.lengths.nonce
            ),
        }
    }
}

/// Registers on the first server that accepts.
async fn register(cfgs: &[Config]) -> Result<Session, Box<dyn std::error::Error>> {
    let mut last: Option<kage_oast::Error> = None;
    for cfg in cfgs {
        match Session::register(cfg).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(|| "no server to try".into(), Into::into))
}

pub(crate) async fn run(args: OastArgs) -> CliResult {
    let explicit = explicit_lengths(&args)?;
    let mut cfgs = checked_configs(&args, explicit)?;
    if args.check {
        let check = check_server(&cfgs[0]).await?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&check)?);
        } else {
            print_check(&check);
        }
        return Ok(());
    }
    measure_configs(&mut cfgs, &args, explicit.is_some()).await;
    let session = register(&cfgs).await?;

    let domains = session.domains().to_vec();
    let number = args.number as usize;
    let mut probes = Vec::with_capacity(number);
    for i in 0..number {
        let domain = &domains[i % domains.len()];
        probes.push(session.next_probe_on(domain)?);
    }
    for probe in &probes {
        if args.json {
            println!(
                "{}",
                serde_json::json!({"event": "registered", "domain": probe.domain,
                    "correlation_id": session.correlation_id()})
            );
        } else {
            println!("{}", probe.domain);
        }
    }

    if !args.host_file.is_empty() {
        let mut loaded = Vec::with_capacity(args.host_file.len());
        for path in &args.host_file {
            let data = match std::fs::read(path) {
                Ok(data) => data,
                Err(e) => {
                    let _ = session.deregister().await;
                    return Err(format!("read host file {}: {e}", path.display()).into());
                }
            };
            let Some(name) = path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
            else {
                let _ = session.deregister().await;
                return Err(format!("host file {} has no usable name", path.display()).into());
            };
            loaded.push((name.to_owned(), data));
        }
        let files: Vec<UploadFile<'_>> = loaded
            .iter()
            .map(|(name, data)| UploadFile {
                name: name.as_str(),
                data: data.as_slice(),
            })
            .collect();
        let hosted = match session.upload(&files).await {
            Ok(hosted) => hosted,
            Err(e) => {
                let _ = session.deregister().await;
                return Err(e.into());
            }
        };
        let probe = &probes[0];
        for file in &hosted {
            let url = file.url("http", probe);
            let ftp_url = file.ftp_url(probe);
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "hosted",
                        "name": file.name,
                        "size": file.size,
                        "sha256": file.sha256,
                        "url": url,
                        "ftp_url": ftp_url,
                    })
                );
            } else {
                println!("{url}");
            }
        }
    }

    if !args.json {
        eprintln!(
            "polling {} every {}s, Ctrl-C to stop",
            session.endpoint().host,
            args.poll_interval
        );
    }
    let watch = watch(&session, args.poll_interval, args.json);
    let res = match args.duration {
        Some(secs) => tokio::select! {
            r = watch => r,
            r = tokio::signal::ctrl_c() => r.map_err(Into::into),
            () = tokio::time::sleep(Duration::from_secs(secs)) => Ok(()),
        },
        None => tokio::select! {
            r = watch => r,
            r = tokio::signal::ctrl_c() => r.map_err(Into::into),
        },
    };
    // Interactions that arrived after the last tick are still worth printing.
    if let Ok(batch) = session.poll().await {
        print_all(&batch, args.json)?;
    }
    let dereg = session.deregister().await;
    res?;
    dereg?;
    if !args.json {
        eprintln!("deregistered");
    }
    Ok(())
}

fn print_check(check: &ServerCheck) {
    println!("server check ok");
    println!(
        "lengths: correlation={} nonce={}",
        check.lengths.correlation, check.lengths.nonce
    );
    match &check.capabilities {
        Some(caps) => println!(
            "capabilities: upload={} upload_max_file_size={} upload_max_files={} ftp={}",
            caps.upload, caps.upload_max_file_size, caps.upload_max_files, caps.ftp
        ),
        None => println!("capabilities: unknown (server predates v1.4)"),
    }
    println!("dynamic_response: {}", check.dynamic_response);
    println!("wildcard: {}", check.wildcard);
    println!("domains:");
    for domain in &check.domains {
        let dns = match domain.dns {
            Some(true) => "yes",
            Some(false) => "no",
            None => "not checked",
        };
        println!(
            "  {}: http={} dns={dns}",
            domain.domain,
            if domain.http { "yes" } else { "no" }
        );
    }
    match &check.listeners {
        Some(listeners) => {
            println!("listeners:");
            for listener in listeners {
                println!(
                    "  {}:{} {}",
                    listener.name,
                    listener.port,
                    if listener.reachable {
                        "reachable"
                    } else {
                        "unreachable"
                    }
                );
            }
        }
        None => println!("listeners: not checked (proxy configured)"),
    }
}

async fn watch(session: &Session, interval: u64, json: bool) -> CliResult {
    let mut tick = tokio::time::interval(Duration::from_secs(interval));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match session.poll().await {
            Ok(batch) => print_all(&batch, json)?,
            Err(kage_oast::Error::Status { status: 400, .. }) => {
                eprintln!(
                    "kage: poll failed: the server lost the registration; registering the same ids again"
                );
                match session.register_again().await {
                    Ok(()) => {}
                    Err(kage_oast::Error::AlreadyRegistered) => {
                        eprintln!("kage: registering again: the server still holds the id");
                    }
                    Err(e) => eprintln!("kage: registering again failed: {e}"),
                }
            }
            Err(err) => eprintln!("kage: poll failed: {err}"),
        }
    }
}

fn print_all(batch: &PollBatch, json: bool) -> CliResult {
    if batch.skipped > 0 {
        eprintln!("kage: skipped {} undecodable interaction(s)", batch.skipped);
    }
    if batch.foreign > 0 {
        eprintln!(
            "kage: foreign {} interaction(s) of other clients ignored",
            batch.foreign
        );
    }
    for it in &batch.interactions {
        if json {
            println!("{}", serde_json::to_string(it)?);
        } else {
            let when = it.timestamp.map(|t| t.to_string()).unwrap_or_default();
            let qtype = if it.q_type.is_empty() {
                String::new()
            } else {
                format!(" {}", it.q_type)
            };
            let source = match it.source {
                kage_oast::Source::Session => "",
                kage_oast::Source::Shared => " [shared]",
                kage_oast::Source::Wildcard => " [wildcard]",
            };
            println!(
                "[{when}] {}{qtype} {} from {}{source}",
                it.protocol.to_uppercase(),
                it.full_id,
                it.remote_address
            );
        }
    }
    Ok(())
}

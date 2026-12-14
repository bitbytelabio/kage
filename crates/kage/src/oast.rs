//! `kage oast`: watch out-of-band interactions on an Interactsh server.

use std::time::Duration;

use kage_oast::{
    Config, Deployment, Endpoint, PUBLIC_POOL, PollBatch, Session, is_known_public_server,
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
}

fn parse_deployment(s: &str) -> Result<Deployment, String> {
    s.parse()
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The servers to try, in order: `--server` alone, else (with `--allow-public-server`) the
/// public pool. Public servers are refused without the per-run opt-in, before any connection.
fn checked_configs(args: &OastArgs) -> Result<Vec<Config>, String> {
    let proxy = args.proxy.clone().filter(|p| !p.trim().is_empty());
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
            .map(|h| {
                let mut cfg = Config::new(*h);
                cfg.proxy.clone_from(&proxy);
                cfg
            })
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
    cfg.proxy = proxy;
    Ok(vec![cfg])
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
    let cfgs = checked_configs(&args)?;
    let session = register(&cfgs).await?;
    let probe = session.next_probe()?;
    if args.json {
        println!(
            "{}",
            serde_json::json!({"event": "registered", "domain": probe.domain,
                "correlation_id": session.correlation_id()})
        );
    } else {
        println!("{}", probe.domain);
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

async fn watch(session: &Session, interval: u64, json: bool) -> CliResult {
    let mut tick = tokio::time::interval(Duration::from_secs(interval));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        match session.poll().await {
            Ok(batch) => print_all(&batch, json)?,
            Err(kage_oast::Error::Status { status: 400, .. }) => {
                // The server lost the registration (restart): register the same ids again.
                session.register_again().await?;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn print_all(batch: &PollBatch, json: bool) -> CliResult {
    if batch.skipped > 0 {
        eprintln!("kage: skipped {} undecodable interaction(s)", batch.skipped);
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
            println!(
                "[{when}] {}{qtype} {} from {}",
                it.protocol.to_uppercase(),
                it.full_id,
                it.remote_address
            );
        }
    }
    Ok(())
}

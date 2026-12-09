//! `kage`: run the capture proxy standalone and read what it recorded.

#[cfg(feature = "browser-fingerprint")]
mod fp;
mod graphql;
mod grpc;
mod intruder;
mod oast;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use kage_proxy::{
    HarExportOptions, HarImportOptions, PageQuery, Socks5Config, Traffic, TrafficOptions,
};

#[derive(Parser)]
#[command(name = "kage", version, about = "kage capture proxy")]
struct Cli {
    /// Data directory holding the index, blobs and CA.
    #[arg(long, global = true, default_value = "./kage-data")]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the recording MITM proxy until Ctrl-C.
    Proxy(ProxyArgs),
    /// Print the absolute path of the CA certificate clients must trust.
    Ca,
    /// List recorded exchanges as JSON lines.
    History {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        status: Option<String>,
        /// 1-based page number.
        #[arg(long, default_value_t = 1)]
        page: i32,
        #[arg(long, default_value_t = 50)]
        size: i32,
    },
    /// Export or import HAR 1.2 documents.
    Har {
        #[command(subcommand)]
        cmd: HarCmd,
    },
    /// Print an Interactsh probe domain and its out-of-band interactions until Ctrl-C.
    Oast(oast::OastArgs),
    /// Run a Turbo Intruder-style Rhai attack script against an endpoint.
    Intruder(intruder::IntruderArgs),
    /// Call gRPC, gRPC-Web and Connect services, with reflection and schema support.
    Grpc(grpc::GrpcArgs),
    /// Introspect, fingerprint and query GraphQL endpoints.
    Graphql(graphql::GraphqlArgs),
    /// Capture browser fingerprint profiles and send as a browser.
    #[cfg(feature = "browser-fingerprint")]
    Fp(fp::FpArgs),
}

#[derive(clap::Args)]
struct ProxyArgs {
    /// Listen address of the HTTP(S) proxy.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    /// Upstream proxy URL the recorded traffic is forwarded through.
    #[arg(long)]
    upstream: Option<String>,
    /// Also listen for SOCKS5 CONNECT on this address.
    #[arg(long)]
    socks5: Option<String>,
    /// Enable SOCKS5 UDP ASSOCIATE (needs --socks5) (QUIC to any port is intercepted as HTTP/3).
    #[arg(long, requires = "socks5")]
    socks5_udp: bool,
    /// Also listen for transparently redirected TCP (`SO_ORIGINAL_DST`) on this address.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    transparent: Option<String>,
    /// Also listen for TPROXY-redirected UDP on this address; QUIC is intercepted as HTTP/3.
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "ADDR")]
    transparent_udp: Option<String>,
    /// Send HTTP/1 and HTTP/2 clients' requests upstream over HTTP/3: `alt-svc` once the
    /// origin advertised it, `force` for every https origin (TCP when QUIC fails).
    #[arg(long, value_enum, default_value_t = UpstreamH3Arg::Off)]
    upstream_h3: UpstreamH3Arg,
    /// Reverse QUIC listener: `LISTEN=URL` serves HTTP/3 on the UDP address LISTEN as the
    /// https origin URL, recording every exchange.
    #[arg(long, value_name = "LISTEN=URL")]
    quic_reverse: Option<String>,
    /// Also listen for WireGuard clients (phones) on this UDP address; prints each peer's client config.
    #[arg(long, value_name = "ADDR")]
    wireguard: Option<String>,
    /// Host[:port] devices dial for --wireguard (default: the bound address).
    #[arg(long, requires = "wireguard")]
    wireguard_endpoint: Option<String>,
}

#[derive(Subcommand)]
enum HarCmd {
    /// Write recorded exchanges to a HAR file.
    Export {
        #[arg(long)]
        out: PathBuf,
        /// Only these hosts (repeatable).
        #[arg(long = "host")]
        hosts: Vec<String>,
    },
    /// Import a HAR file into the store.
    Import { file: PathBuf },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("kage: start runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("kage: {err}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) type CliResult = Result<(), Box<dyn std::error::Error>>;

async fn run(cli: Cli) -> CliResult {
    match cli.cmd {
        Cmd::Proxy(args) => proxy(&cli.data, args).await,
        Cmd::Ca => {
            let tr = Traffic::open(&cli.data, TrafficOptions::new("127.0.0.1:0"))?;
            let path = tr.ca_cert_path();
            let abs = std::path::absolute(&path).unwrap_or(path);
            println!("{}", abs.display());
            tr.close()?;
            Ok(())
        }
        Cmd::History {
            host,
            method,
            status,
            page,
            size,
        } => {
            let tr = Traffic::open(&cli.data, TrafficOptions::new("127.0.0.1:0"))?;
            let q = PageQuery {
                host: host.unwrap_or_default(),
                method: method.unwrap_or_default(),
                status: status.unwrap_or_default(),
                ..PageQuery::default()
            };
            let (rows, total) = tr.page(&q, page.saturating_sub(1), size)?;
            for row in &rows {
                println!("{}", serde_json::to_string(row)?);
            }
            eprintln!("total: {total}");
            tr.close()?;
            Ok(())
        }
        Cmd::Har { cmd } => har(&cli.data, cmd),
        Cmd::Oast(args) => oast::run(args).await,
        Cmd::Intruder(args) => intruder::run(&cli.data, args).await,
        Cmd::Grpc(args) => grpc::run(args).await,
        Cmd::Graphql(args) => graphql::run(args).await,
        #[cfg(feature = "browser-fingerprint")]
        Cmd::Fp(args) => fp::run(&cli.data, args).await,
    }
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum UpstreamH3Arg {
    Off,
    AltSvc,
    Force,
}

async fn proxy(data: &Path, args: ProxyArgs) -> CliResult {
    let mut opts = TrafficOptions::new(args.listen);
    opts.upstream_h3 = match args.upstream_h3 {
        UpstreamH3Arg::Off => kage_engine::UpstreamH3::Off,
        UpstreamH3Arg::AltSvc => kage_engine::UpstreamH3::AltSvc,
        UpstreamH3Arg::Force => kage_engine::UpstreamH3::Force,
    };
    let tr = Traffic::open(data, opts)?;
    if let Some(up) = &args.upstream {
        tr.set_upstream_proxy(up)?;
    }
    eprintln!("CA certificate: {}", tr.ca_cert_path().display());
    if let Some(addr) = args.socks5 {
        let bound = tr
            .start_socks5(Socks5Config {
                addr,
                enable_udp: args.socks5_udp,
                ..Socks5Config::default()
            })
            .await?;
        eprintln!("socks5 listening on {bound}");
    }
    #[cfg(target_os = "linux")]
    if let Some(addr) = args.transparent {
        let bound = tr
            .start_transparent_tcp(kage_proxy::TransparentTcpConfig {
                addr,
                ..kage_proxy::TransparentTcpConfig::default()
            })
            .await?;
        eprintln!("transparent TCP listening on {bound}");
    }
    #[cfg(target_os = "linux")]
    if let Some(addr) = args.transparent_udp {
        let bound = tr
            .start_transparent_udp(kage_proxy::TransparentUdpConfig {
                addr,
                ..kage_proxy::TransparentUdpConfig::default()
            })
            .await?;
        eprintln!("transparent UDP listening on {bound}");
    }
    if let Some(spec) = args.quic_reverse {
        let (listen, url) = spec
            .split_once('=')
            .ok_or("--quic-reverse takes LISTEN=URL")?;
        let bound = tr
            .start_quic_reverse(kage_proxy::QuicReverseConfig {
                listen: listen.to_owned(),
                target: url.to_owned(),
            })
            .await?;
        eprintln!("QUIC reverse listening on {bound} → {url}");
    }
    if let Some(addr) = args.wireguard {
        let bound = tr
            .start_wireguard(kage_proxy::WireGuardConfig {
                addr,
                ..kage_proxy::WireGuardConfig::default()
            })
            .await?;
        if tr.wireguard_status()?.peers.is_empty() {
            tr.add_wireguard_peer("device-1")?;
        }
        eprintln!("WireGuard listening on {bound}");
        let endpoint = wireguard_endpoint(args.wireguard_endpoint.as_deref(), &bound);
        let rule = "-".repeat(60);
        for peer in tr.wireguard_status()?.peers {
            let name = &peer.peer.name;
            eprintln!("{rule}\nWireGuard peer {name}:\n");
            eprint!("{}", tr.wireguard_client_config(name, &endpoint)?);
            eprintln!("{rule}");
        }
    }
    eprintln!("listening on {}", tr.proxy_addr());
    let serve = Arc::clone(&tr);
    let res = tokio::select! {
        r = serve.start() => r.map_err(Into::into),
        r = tokio::signal::ctrl_c() => r.map_err(Into::into),
    };
    tr.close()?;
    res
}

/// The `Endpoint` of the printed WireGuard configs: `flag` with the bound port added when it
/// names none, else the bound address itself.
fn wireguard_endpoint(flag: Option<&str>, bound: &str) -> String {
    let Some(host) = flag.map(str::trim).filter(|h| !h.is_empty()) else {
        return bound.to_owned();
    };
    let port = bound.rsplit_once(':').map_or("51820", |(_, p)| p);
    if host.parse::<std::net::SocketAddr>().is_ok() {
        return host.to_owned();
    }
    if let Ok(v6) = host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>() {
        return format!("[{v6}]:{port}");
    }
    match host.rsplit_once(':') {
        Some((_, p)) if p.parse::<u16>().is_ok() => host.to_owned(),
        _ => format!("{host}:{port}"),
    }
}

fn har(data: &Path, cmd: HarCmd) -> CliResult {
    let tr = Traffic::open(data, TrafficOptions::new("127.0.0.1:0"))?;
    let res = match cmd {
        HarCmd::Export { out, hosts } => (|| -> CliResult {
            let q = PageQuery {
                hosts,
                ..PageQuery::default()
            };
            let (doc, meta) = tr.export_har(&q, HarExportOptions::default())?;
            std::fs::write(&out, serde_json::to_vec_pretty(&doc)?)?;
            eprintln!(
                "exported {} of {} exchanges",
                meta.exported, meta.total_matched
            );
            Ok(())
        })(),
        HarCmd::Import { file } => (|| -> CliResult {
            let raw = std::fs::read(&file)?;
            let result = tr.import_har(&raw, HarImportOptions::default())?;
            println!("{}", serde_json::to_string(&result)?);
            Ok(())
        })(),
    };
    tr.close()?;
    res
}

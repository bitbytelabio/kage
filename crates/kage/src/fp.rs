//! `kage fp`: capture browser fingerprint profiles with a local oracle, list the embedded ones,
//! and send a request as one of them.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use sha2::Digest as _;
use std::io::Read as _;
use tokio_util::sync::CancellationToken;

use crate::CliResult;

const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 16 << 20;
const PRINT_DRAIN: Duration = Duration::from_millis(500);

#[derive(clap::Args)]
pub(crate) struct FpArgs {
    #[command(subcommand)]
    cmd: FpCmd,
}

#[derive(clap::Subcommand)]
enum FpCmd {
    /// Serve the fingerprint oracle (HTTPS + HTTP/3 on one port) and write each browser's
    /// profile to OUT; stops on Ctrl-C or stdin EOF.
    Serve {
        #[arg(long, default_value = "127.0.0.1:4433")]
        listen: SocketAddr,
        #[arg(long)]
        out: PathBuf,
    },
    /// Send a GET as an embedded browser profile and print the response.
    Send {
        #[arg(long)]
        profile: String,
        /// HTTP version: 1.1, 2 or 3 (1.1 and 2 follow the server's ALPN choice).
        #[arg(long, default_value = "2")]
        http: String,
        /// Skip certificate verification.
        #[arg(long)]
        insecure: bool,
        url: String,
    },
    /// List the embedded browser profiles as JSON lines.
    Profiles,
}

pub(crate) async fn run(args: FpArgs) -> CliResult {
    match args.cmd {
        FpCmd::Serve { listen, out } => serve(listen, out).await,
        FpCmd::Send {
            profile,
            http,
            insecure,
            url,
        } => send(&profile, &http, insecure, &url).await,
        FpCmd::Profiles => {
            for p in kage_engine::browser_profiles() {
                println!("{}", serde_json::to_string(&p)?);
            }
            Ok(())
        }
    }
}

async fn serve(listen: SocketAddr, out: PathBuf) -> CliResult {
    let ca = Arc::new(kage_engine::SelfSignCa::open(
        kage_daemon::ca::ensure()?.dir,
    )?);
    let ca_path = ca.ca_cert_path().ok_or("CA without a store path")?;
    println!("ca: {}", std::path::absolute(&ca_path)?.display());
    let leaf = ca.get_cert("localhost")?;
    let der = leaf.cert.first().ok_or("leaf without a certificate")?;
    let (_, cert) = x509_parser::parse_x509_certificate(der)?;
    let spki = sha2::Sha256::digest(cert.tbs_certificate.subject_pki.raw);
    println!(
        "spki: {}",
        base64::engine::general_purpose::STANDARD.encode(spki)
    );

    let stop = CancellationToken::new();
    let (events_tx, mut events) = tokio::sync::mpsc::unbounded_channel();
    let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
    let oracle = tokio::spawn(kage_engine::serve_fingerprint_oracle(
        listen,
        ca,
        Some(out),
        events_tx,
        bound_tx,
        stop.clone(),
    ));
    if let Ok(addr) = bound_rx.await {
        println!("listening: {addr}");
    }
    // A plain thread: a pending tokio stdin read would hold up runtime shutdown after Ctrl-C.
    let stdin_stop = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        let mut stdin = std::io::stdin();
        while matches!(stdin.read(&mut buf), Ok(n) if n > 0) {}
        stdin_stop.cancel();
    });
    let ctrl_c_stop = stop.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        ctrl_c_stop.cancel();
    });
    let printer = tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            println!("{e}");
        }
    });
    let res = oracle.await?;
    // Lingering browser connections keep event senders alive: print what is queued, then go.
    let _ = tokio::time::timeout(PRINT_DRAIN, printer).await;
    res.map_err(Into::into)
}

async fn send(profile: &str, http: &str, insecure: bool, url: &str) -> CliResult {
    if !matches!(http, "1.1" | "2" | "3") {
        return Err(format!("unsupported --http version {http:?} (expected 1.1, 2, or 3)").into());
    }
    let fp = kage_engine::profile_fingerprint(profile)
        .ok_or_else(|| format!("unknown browser profile {profile:?}"))?;
    let ua = kage_engine::browser_profiles()
        .into_iter()
        .find(|p| fp.id.strip_prefix("profile:") == Some(p.id.as_str()))
        .map(|p| p.user_agent)
        .unwrap_or_default();
    let uri: http::Uri = url.parse()?;
    if uri.scheme_str() != Some("https") {
        return Err("kage fp send needs an https URL".into());
    }
    let raw_host = uri.host().ok_or("URL without a host")?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = uri.port_u16().unwrap_or(443);
    let host_header = if port == 443 {
        raw_host.to_owned()
    } else {
        format!("{raw_host}:{port}")
    };
    let deadline = tokio::time::Instant::now() + SEND_TIMEOUT;
    let remaining = || {
        deadline
            .checked_duration_since(tokio::time::Instant::now())
            .unwrap_or(Duration::from_millis(1))
    };
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(remaining(), tokio::net::lookup_host((host.as_str(), port)))
            .await
            .map_err(|_| "DNS resolution timed out")??
            .collect();
    if addrs.is_empty() {
        return Err(format!("DNS resolution returned no addresses for {host}").into());
    }
    let policy = if insecure {
        kage_engine::UpstreamTlsPolicy::insecure()
    } else {
        kage_engine::UpstreamTlsPolicy::new(true, Vec::new(), Vec::new())
    };
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req = http::Request::get(uri.clone())
        .header(http::header::USER_AGENT, &ua)
        .header(http::header::ACCEPT, "*/*")
        .body(bytes::Bytes::new())?;
    if http == "3" {
        let (parts, body, _, ja4) = kage_engine::fingerprinted_h3_send(
            &fp,
            addrs,
            &host,
            &target,
            req,
            MAX_BODY,
            &policy,
            remaining(),
            None,
        )
        .await?;
        eprintln!("quic ja4: {ja4}");
        println!("HTTP/3 {}", parts.status.as_u16());
        println!("{}", String::from_utf8_lossy(&body));
        return Ok(());
    }
    let tcp = tokio::time::timeout(remaining(), tokio::net::TcpStream::connect(&addrs[..]))
        .await
        .map_err(|_| "TCP connect timed out")??;
    let (io, alpn) = tokio::time::timeout(
        remaining(),
        kage_engine::connect_fingerprinted_tls(Box::new(tcp), &fp, &host, &policy),
    )
    .await
    .map_err(|_| "TLS handshake timed out")??;
    eprintln!("ja4: {}", fp.ja4);
    if alpn.as_deref() == Some(b"h2") {
        let (parts, body, _) = tokio::time::timeout(
            remaining(),
            kage_engine::fingerprinted_h2_send(io, &fp, req, MAX_BODY),
        )
        .await
        .map_err(|_| "HTTP/2 request timed out")??;
        println!("HTTP/2 {}", parts.status.as_u16());
        println!("{}", String::from_utf8_lossy(&body));
        return Ok(());
    }
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let raw = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let resp = kage_wire::send_h1(io, raw.as_bytes(), false, remaining(), MAX_BODY).await?;
    println!("{}", String::from_utf8_lossy(&resp.raw));
    Ok(())
}

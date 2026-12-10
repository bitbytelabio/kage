//! `kage`: the agent-facing client of `kaged` (sessions, traffic views, exec, events), plus
//! standalone tools (`ca`, `har`, `grpc`, `graphql`, `fp`, `intruder`).

mod client;
mod client_blob;
mod domain;
#[cfg(feature = "browser-fingerprint")]
mod fp;
mod graphql;
mod grpc;
mod intruder;
mod links;
mod mcp;
mod oast;
mod output;
mod plan;
mod skill;
mod verbs;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use kage_proxy::{HarExportOptions, HarImportOptions, PageQuery, Traffic, TrafficOptions};
use kage_rpc::{RpcError, exit};

use output::Fmt;

#[derive(Parser)]
#[command(
    name = "kage",
    version,
    about = "kage: a CLI-first Burp Suite for agents. Verbs talk to kaged (spawned on demand); \
             `kage ref <topic>` documents the API, `kage exec` runs Rhai against it.",
    after_help = "Registry verbs (kage <group> --help): send, diff, account, secret, vault, passkey, otp, persona, icpt, \
                  rewrite, hook, tap, ws, net, seq, oast, mail, captcha, browser, job, scan, issue, authz, audit, import, \
                  export, pack, link, config (graphql.* and grpc.* through `kage call`). \
                  Exit codes: 0 ok, 1 runtime, 2 usage, 3 not found, 4 daemon, 5 pending (wait again), \
                  6 script error, 7 budget, 8 cancelled, 9 vault sealed. \
                  CI: kage plan run ci.yaml."
)]
pub(crate) struct Cli {
    /// Project data directory (default: KAGE_DATA, else the nearest kage-data/ above the
    /// working directory, else ./kage-data).
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    /// Session handle or key (default: KAGE_SESSION, else omp:$PI_SESSION_ID, else tty:<ppid>).
    #[arg(long, global = true)]
    session: Option<String>,
    /// Force JSON / NDJSON output (the default when stdout is not a terminal).
    #[arg(long, global = true)]
    json: bool,
    /// Force human-readable output.
    #[arg(long, global = true, conflicts_with = "json")]
    text: bool,
    /// Read a linked project (kage link add) through its own kaged, read-only.
    #[arg(long, global = true, value_name = "LINK")]
    project: Option<String>,
    /// Retry-safe call (default: KAGE_IDEMPOTENCY_KEY): repeating a sending or mutating
    /// command with the same key and arguments within 24 h returns the first result.
    #[arg(long, global = true, value_name = "KEY")]
    idempotency_key: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Sessions: leases with a traffic tag, scope view and persistent exec state.
    #[command(subcommand)]
    Session(verbs::SessionCmd),
    /// Run Rhai against the domain API (variables and fns persist per session).
    Exec(verbs::ExecArgs),
    /// Call any registered function without Rhai: kage call history.ls '{"host":"a.t"}'.
    Call {
        /// Dotted function name (kage ref --dump lists them).
        func: String,
        /// Arguments as a JSON object.
        args: Option<String>,
    },
    /// API docs and examples (works without kaged).
    Ref(verbs::RefArgs),
    /// Event stream: one `KAGE-EVENT <kind> …` line per actionable event.
    Watch(verbs::WatchArgs),
    /// Shell exports routing your own tools through Kage (proxy with session tag, CA trust).
    Env {
        #[arg(long, value_enum, default_value_t = verbs::Shell::Sh)]
        shell: verbs::Shell,
    },
    /// MCP server over stdio: session_open/list/close, exec, ref, call, typed tools per
    /// registry function, kage:// resources, event notifications and approval prompts.
    Mcp(mcp::McpArgs),
    /// Project links: other projects read with --project NAME or kage://@NAME/… handles.
    #[command(subcommand)]
    Link(links::LinkCmd),
    /// Install the bundled agent skill.
    #[command(subcommand)]
    Skill(skill::SkillCmd),
    /// List recorded exchanges (NDJSON rows + a meta line; out-of-scope hidden by default).
    #[command(visible_alias = "history")]
    Ls(verbs::LsArgs),
    /// Clipped view of an exchange (or a spilled exec output).
    Show(verbs::ShowArgs),
    /// Full-text search with snippets.
    Search(verbs::SearchArgs),
    /// Site map.
    Map(verbs::MapArgs),
    /// The scope view filter (hides, never blocks).
    #[command(subcommand)]
    Scope(verbs::ScopeCmd),
    /// Talk to kaged: status, stop, list daemons of all projects.
    #[command(subcommand)]
    Daemon(verbs::DaemonCmd),
    /// Run kaged in the foreground (user-run mode) with these listener flags.
    Proxy(verbs::ProxyArgs),
    /// Print the shared Kage CA certificate path; `status`, `trust`, `untrust` manage the OS
    /// trust store browsers read.
    Ca {
        #[command(subcommand)]
        cmd: Option<CaCmd>,
    },
    /// Export or import HAR 1.2 documents.
    Har {
        #[command(subcommand)]
        cmd: HarCmd,
    },
    /// Run a Turbo Intruder-style Rhai attack script against an endpoint.
    Intruder(intruder::IntruderArgs),
    /// Call gRPC, gRPC-Web and Connect services, with reflection and schema support.
    Grpc(grpc::GrpcArgs),
    /// Introspect, fingerprint and query GraphQL endpoints.
    Graphql(graphql::GraphqlArgs),
    /// Capture browser fingerprint profiles and send as a browser.
    #[cfg(feature = "browser-fingerprint")]
    Fp(fp::FpArgs),
    /// Declarative CI plans (YAML): scope, personas, imports, jobs, report, fail_on. Exit 0 ok,
    /// 1 findings ≥ fail_on or a failed job, 2 bad plan, 4 daemon/refused, 8 deadline.
    #[command(subcommand)]
    Plan(plan::PlanCmd),
    /// Registry verbs: kage <group> <verb> [ARGS] [--opt V] (see `kage <group> --help`).
    #[command(external_subcommand)]
    External(Vec<String>),
}

/// `kage oast listen …`: the standalone listener (no kaged).
#[derive(Parser)]
#[command(name = "kage oast listen")]
struct OastListen {
    #[command(flatten)]
    args: oast::OastArgs,
}

#[derive(Subcommand)]
pub(crate) enum HarCmd {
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

#[derive(Subcommand)]
pub(crate) enum CaCmd {
    /// Where the CA is and whether the OS store browsers read holds it (JSON).
    Status,
    /// Trust the CA: Linux → the NSS shared DB; macOS → the login Keychain (needs --keychain).
    Trust {
        #[arg(long)]
        keychain: bool,
    },
    /// Remove it: Linux → every kage-ca-* NSS entry, and profile starts stop re-adding it until
    /// `kage ca trust`; macOS → the Keychain entry (needs --keychain).
    Untrust {
        #[arg(long)]
        keychain: bool,
    },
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
    let fmt = Fmt::pick(cli.json, cli.text);
    if let Some(k) = cli
        .idempotency_key
        .clone()
        .or_else(|| std::env::var("KAGE_IDEMPOTENCY_KEY").ok())
        .filter(|k| !k.is_empty())
    {
        client::set_idempotency_key(k);
    }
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
    match rt.block_on(run(cli, fmt)) {
        Ok(code) => ExitCode::from(code),
        Err(err) => ExitCode::from(output::error(fmt, &err)),
    }
}

pub(crate) type CliResult = Result<(), Box<dyn std::error::Error>>;

fn legacy(r: CliResult) -> Result<u8, RpcError> {
    r.map(|()| exit::OK)
        .map_err(|e| RpcError::new("runtime", e.to_string(), exit::RUNTIME))
}

async fn run(cli: Cli, fmt: Fmt) -> Result<u8, RpcError> {
    let mut data_flag = cli.data.clone();
    if let Some(p) = &cli.project {
        if !read_only_ok(&cli.cmd) {
            return Err(RpcError::new("read_only", format!("this verb cannot run against linked project {p}"), exit::DAEMON)
                .with_hint("linked projects are read-only: ls, show, search, map, call, watch, session info|ls, scope show|check|audit, daemon status and registry reads"));
        }
        let here = client::resolve_data(data_flag.as_deref())?;
        data_flag = Some(links::resolve(&here, p)?);
        client::set_read_only();
    }
    match cli.cmd {
        Cmd::Ca { cmd } => ca(cmd.as_ref()),
        Cmd::Har { cmd } => {
            let data = client::resolve_data(data_flag.as_deref())?;
            legacy(har(&data, cmd))
        }
        Cmd::External(words)
            if words.first().map(String::as_str) == Some("oast")
                && words.get(1).map(String::as_str) == Some("listen") =>
        {
            let l = OastListen::try_parse_from(words[1..].iter())
                .map_err(|e| RpcError::new("usage", e.to_string(), exit::USAGE))?;
            legacy(oast::run(l.args).await)
        }
        Cmd::External(words) => {
            let (words, g) = domain::globals(words)?;
            if let Some(k) = g.idempotency_key.filter(|k| !k.is_empty()) {
                client::set_idempotency_key(k);
            }
            let fmt = if g.json {
                output::set_strict_ndjson();
                Fmt::Json
            } else if g.text {
                Fmt::Text
            } else {
                fmt
            };
            let data = client::resolve_data(g.data.as_deref().or(data_flag.as_deref()))?;
            let key = client::session_key(g.session.as_deref().or(cli.session.as_deref()));
            domain::run(fmt, &data, key, words).await
        }
        Cmd::Intruder(args) => {
            let data = if args.records() {
                client::resolve_data(data_flag.as_deref())?
            } else {
                PathBuf::new()
            };
            legacy(intruder::run(&data, args).await)
        }
        Cmd::Grpc(args) => legacy(grpc::run(args).await),
        Cmd::Graphql(args) => legacy(graphql::run(args).await),
        #[cfg(feature = "browser-fingerprint")]
        Cmd::Fp(args) => legacy(fp::run(args).await),
        Cmd::Ref(args) => verbs::reference(fmt, args),
        Cmd::Skill(cmd) => skill::run(fmt, cmd),
        Cmd::Mcp(args) => {
            let data = client::resolve_data(data_flag.as_deref())?;
            mcp::serve(data, args).await
        }
        Cmd::Link(cmd) => {
            let data = client::resolve_data(data_flag.as_deref())?;
            links::run(fmt, &data, cmd)
        }
        Cmd::Proxy(args) => verbs::proxy(data_flag.as_deref(), args),
        Cmd::Plan(cmd) => {
            let data = client::resolve_data(data_flag.as_deref())?;
            let key = client::session_key(cli.session.as_deref());
            plan::run(&data, key, cmd).await
        }
        cmd => {
            let data = client::resolve_data(data_flag.as_deref())?;
            let key = client::session_key(cli.session.as_deref());
            verbs::run(fmt, &data, key, cmd).await
        }
    }
}

/// Verbs that may run against a linked project (`--project`): reads through its kaged. The
/// daemon refuses non-read functions in the read-only session; this refuses what bypasses it.
fn read_only_ok(cmd: &Cmd) -> bool {
    use verbs::{DaemonCmd, ScopeCmd, SessionCmd};
    match cmd {
        Cmd::Ls(_)
        | Cmd::Show(_)
        | Cmd::Search(_)
        | Cmd::Map(_)
        | Cmd::Call { .. }
        | Cmd::Exec(_)
        | Cmd::Watch(_)
        | Cmd::Ref(_)
        | Cmd::Mcp(_) => true,
        Cmd::Session(s) => matches!(s, SessionCmd::Info | SessionCmd::Ls),
        Cmd::Scope(s) => matches!(
            s,
            ScopeCmd::Show | ScopeCmd::Check { .. } | ScopeCmd::Audit { .. }
        ),
        Cmd::Daemon(d) => matches!(d, DaemonCmd::Status),
        Cmd::External(words) => !(words.len() >= 2 && words[0] == "account" && words[1] == "share"),
        _ => false,
    }
}

/// `kage ca [status|trust|untrust]`: the per-user CA, no data directory.
fn ca(cmd: Option<&CaCmd>) -> Result<u8, RpcError> {
    if let Some(CaCmd::Trust { keychain } | CaCmd::Untrust { keychain }) = cmd {
        let macos = cfg!(target_os = "macos");
        let usage = if *keychain && !macos {
            Some("--keychain is macOS only")
        } else if macos && !*keychain {
            Some(
                "macOS browsers read the login Keychain, which every app of this user trusts: pass --keychain to confirm",
            )
        } else if !macos && !cfg!(target_os = "linux") {
            Some("no supported trust store on this OS; browsers use the SPKI flag")
        } else {
            None
        };
        if let Some(msg) = usage {
            return Err(RpcError::new("usage", msg, exit::USAGE));
        }
    }
    legacy(ca_run(cmd))
}

fn ca_run(cmd: Option<&CaCmd>) -> CliResult {
    use kage_daemon::ca;
    let user_ca = ca::ensure()?;
    let nss_db = || ca::nss_db_default().ok_or("HOME is not set: no NSS DB");
    match cmd {
        None => println!("{}", user_ca.cert.display()),
        Some(CaCmd::Status) => println!(
            "{}",
            serde_json::json!({"cert": user_ca.cert, "sha256": user_ca.sha256, "store": ca::status(&user_ca)})
        ),
        Some(CaCmd::Trust { .. }) => {
            if cfg!(target_os = "linux") {
                ca::nss_install(&nss_db()?, &user_ca)?;
            } else {
                ca::keychain_install(&user_ca)?;
            }
            println!("{}", serde_json::to_string(&ca::status(&user_ca))?);
        }
        Some(CaCmd::Untrust { .. }) => {
            if cfg!(target_os = "linux") {
                let removed = ca::nss_untrust(&nss_db()?, &user_ca)?;
                println!(
                    "{}",
                    serde_json::json!({"removed": removed, "store": ca::status(&user_ca)})
                );
            } else {
                ca::keychain_remove(&user_ca)?;
                println!("{}", serde_json::to_string(&ca::status(&user_ca))?);
            }
        }
    }
    Ok(())
}

/// The project store at `data`, opened in-process with the shared Kage CA (tools without kaged).
pub(crate) fn open_traffic(data: &Path) -> Result<Arc<Traffic>, Box<dyn std::error::Error>> {
    let mut opts = TrafficOptions::new("127.0.0.1:0");
    opts.ca_dir = Some(kage_daemon::ca::ensure()?.dir);
    Ok(Traffic::open(data, opts)?)
}

fn har(data: &Path, cmd: HarCmd) -> CliResult {
    let tr = open_traffic(data)?;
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

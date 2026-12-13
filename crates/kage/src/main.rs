//! `kage`: the agent-facing client of `kaged` (sessions, traffic views, exec, events), plus
//! standalone tools (`ca`, `fp`, `oast listen`).

// Doc comments on clap types are the CLI help text, where `<verb>` and `[ARGS]` are literal.
#![allow(rustdoc::broken_intra_doc_links, rustdoc::invalid_html_tags)]

mod client;
mod client_blob;
mod domain;
#[cfg(feature = "browser-fingerprint")]
mod fp;
mod links;
mod local;
mod mcp;
mod oast;
mod output;
mod plan;
mod skill;
mod verbs;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use kage_rpc::{RpcError, exit};

use output::Fmt;

#[derive(Parser)]
#[command(
    name = "kage",
    version,
    about = "kage: a CLI-first Burp Suite for agents. Verbs talk to kaged (spawned on demand); \
             `kage ref <topic>` documents the API, `kage exec` runs Rhai against it."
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
    /// Talk to a kaged control port (kaged --control-tcp) instead of this machine's daemon;
    /// from another host tunnel it: ssh -L PORT:127.0.0.1:PORT host.
    #[arg(long, global = true, value_name = "HOST:PORT", env = "KAGE_REMOTE")]
    remote: Option<String>,
    /// The control token for --remote (kaged writes <data>/_kaged/control.token); else
    /// KAGE_REMOTE_TOKEN.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        env = "KAGE_REMOTE_TOKEN_FILE"
    )]
    token_file: Option<PathBuf>,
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
    Ls(Box<verbs::LsArgs>),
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
    /// Capture browser fingerprint profiles and send as a browser.
    #[cfg(feature = "browser-fingerprint")]
    Fp(fp::FpArgs),
    /// Declarative CI plans (YAML): scope, personas, imports, jobs, report, fail_on. Exit 0 ok,
    /// 1 findings ≥ fail_on or a failed job, 2 bad plan, 4 daemon/refused, 8 deadline.
    #[command(subcommand)]
    Plan(plan::PlanCmd),
    /// Run a command with all its traffic captured (Linux: its own user + network namespace
    /// routed through kaged). Exits with the command's code.
    Run(local::RunArgs),
    /// The namespace side of `kage run` (internal).
    #[command(name = "__netns-run", hide = true)]
    NetnsRun(local::NetnsArgs),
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
    let cmd = Cli::command();
    let builtins: Vec<String> = cmd
        .get_subcommands()
        .map(|c| c.get_name().to_owned())
        .collect();
    let builtins: Vec<&str> = builtins.iter().map(String::as_str).collect();
    let help = domain::after_help(&builtins);
    let matches = cmd.after_help(help).get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    // Before any runtime thread exists: unshare(CLONE_NEWUSER) refuses a multithreaded process.
    if let Cmd::NetnsRun(a) = &cli.cmd {
        return ExitCode::from(local::netns_main(a));
    }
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

/// What does not work over `--remote`: verbs that run on this machine.
fn local_only(cli: &Cli) -> Option<&'static str> {
    use verbs::DaemonCmd;
    if cli.project.is_some() {
        return Some("--project");
    }
    match &cli.cmd {
        Cmd::Proxy(_) => Some("proxy"),
        Cmd::Run(_) | Cmd::NetnsRun(_) => Some("run"),
        Cmd::Ca { .. } => Some("ca"),
        #[cfg(feature = "browser-fingerprint")]
        Cmd::Fp(_) => Some("fp"),
        Cmd::Link(_) => Some("link"),
        Cmd::Env { .. } => Some("env"),
        Cmd::Daemon(DaemonCmd::Ls) => Some("daemon ls"),
        Cmd::Daemon(DaemonCmd::Stop { .. }) => Some("daemon stop"),
        Cmd::Show(a) if a.raw_local() => Some("show --raw --local"),
        Cmd::External(words) => local_verb(words),
        _ => None,
    }
}

/// Registry-looking verbs that run on this machine: `account share` (reads two local projects)
/// and `oast listen` (a standalone listener).
fn local_verb(words: &[String]) -> Option<&'static str> {
    match (
        words.first().map(String::as_str),
        words.get(1).map(String::as_str),
    ) {
        (Some("account"), Some("share")) => Some("account share"),
        (Some("oast"), Some("listen")) => Some("oast listen"),
        _ => None,
    }
}

fn usage(msg: impl Into<String>) -> RpcError {
    RpcError::new("usage", msg, exit::USAGE)
}

fn remote_refused(name: &str) -> RpcError {
    usage(format!(
        "kage {name} works on the local machine only; drop --remote"
    ))
}

fn read_only_refused(link: &str) -> RpcError {
    RpcError::new("read_only", format!("this verb cannot run against linked project {link}"), exit::DAEMON)
        .with_hint("linked projects are read-only: ls, show, search, map, call, watch, session info|ls, scope show|check|audit, daemon status and registry reads")
}

/// The control token of `--remote`: `--token-file` (trimmed), else `KAGE_REMOTE_TOKEN`.
fn remote_token(file: Option<&std::path::Path>) -> Result<String, RpcError> {
    if let Some(f) = file {
        let t = std::fs::read_to_string(f).map_err(|e| {
            RpcError::new(
                "usage",
                format!("--token-file {}: {e}", f.display()),
                exit::USAGE,
            )
        })?;
        return Ok(t.trim().to_owned());
    }
    std::env::var("KAGE_REMOTE_TOKEN")
        .ok()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            RpcError::new(
                "usage",
                "--remote needs --token-file or KAGE_REMOTE_TOKEN (kaged writes <data>/_kaged/control.token)",
                exit::USAGE,
            )
        })
}

/// The project data directory; none over `--remote` (the daemon has its own).
fn data_dir(flag: Option<&std::path::Path>) -> Result<PathBuf, RpcError> {
    if client::remote().is_some() {
        return Ok(PathBuf::new());
    }
    client::resolve_data(flag)
}

async fn run(cli: Cli, fmt: Fmt) -> Result<u8, RpcError> {
    if let Some(addr) = cli.remote.clone().filter(|a| !a.is_empty()) {
        if let Some(name) = local_only(&cli) {
            return Err(remote_refused(name));
        }
        // Registry verbs connect after parsing their trailing globals: `--token-file` may follow.
        if !matches!(cli.cmd, Cmd::External(_)) {
            client::set_remote(addr, remote_token(cli.token_file.as_deref())?);
        }
    }
    let mut data_flag = cli.data.clone();
    if let Some(p) = &cli.project {
        if !read_only_ok(&cli.cmd) {
            return Err(read_only_refused(p));
        }
        let here = client::resolve_data(data_flag.as_deref())?;
        data_flag = Some(links::resolve(&here, p)?);
        client::set_read_only();
    }
    match cli.cmd {
        Cmd::Ca { cmd } => ca(cmd.as_ref()),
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
                Fmt::Json
            } else if g.text {
                Fmt::Text
            } else {
                fmt
            };
            // Trailing `--remote`/`--token-file`/`--project` act like the leading ones.
            let lead = cli.remote.clone().filter(|a| !a.is_empty());
            let trail = g.remote.filter(|a| !a.is_empty());
            if let (Some(l), Some(t)) = (&lead, &trail)
                && l != t
            {
                return Err(usage("--remote given twice with different addresses"));
            }
            if let Some(addr) = trail.or(lead) {
                if let Some(name) = local_verb(&words) {
                    return Err(remote_refused(name));
                }
                let file = g.token_file.as_deref().or(cli.token_file.as_deref());
                client::set_remote(addr, remote_token(file)?);
            }
            let project = g.project.as_deref().or(cli.project.as_deref());
            let trailing = external_data(project, g.data, None)?;
            if let Some(p) = g.project.as_deref() {
                match cli.project.as_deref() {
                    Some(c) if c != p => {
                        return Err(usage("--project given twice with different links"));
                    }
                    Some(_) => {}
                    None => {
                        if client::remote().is_some() {
                            return Err(remote_refused("--project"));
                        }
                        if local_verb(&words).is_some() {
                            return Err(read_only_refused(p));
                        }
                        let here = client::resolve_data(data_flag.as_deref())?;
                        data_flag = Some(links::resolve(&here, p)?);
                        client::set_read_only();
                    }
                }
            }
            let data = data_dir(trailing.or(data_flag).as_deref())?;
            let key = client::session_key(g.session.as_deref().or(cli.session.as_deref()));
            domain::run(fmt, &data, key, words).await
        }
        #[cfg(feature = "browser-fingerprint")]
        Cmd::Fp(args) => legacy(fp::run(args).await),
        Cmd::Ref(args) => verbs::reference(fmt, args),
        Cmd::Skill(cmd) => skill::run(fmt, cmd),
        Cmd::Mcp(args) => {
            let data = data_dir(data_flag.as_deref())?;
            mcp::serve(data, args).await
        }
        Cmd::Link(cmd) => {
            let data = client::resolve_data(data_flag.as_deref())?;
            links::run(fmt, &data, cmd)
        }
        Cmd::Proxy(args) => verbs::proxy(data_flag.as_deref(), args),
        Cmd::Run(args) => local::run(data_flag.as_deref(), cli.session.as_deref(), args).await,
        Cmd::NetnsRun(_) => unreachable!("handled before the runtime starts"),
        Cmd::Plan(cmd) => {
            let data = data_dir(data_flag.as_deref())?;
            let key = client::session_key(cli.session.as_deref());
            plan::run(&data, key, cmd).await
        }
        cmd => {
            let data = data_dir(data_flag.as_deref())?;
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
        Cmd::External(words) => local_verb(words).is_none(),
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

/// The data dir of a domain verb: its own trailing `--data`, else the global one (which
/// `--project` resolved); a trailing `--data` with `--project` is ambiguous.
fn external_data(
    project: Option<&str>,
    trailing: Option<std::path::PathBuf>,
    data_flag: Option<std::path::PathBuf>,
) -> Result<Option<std::path::PathBuf>, RpcError> {
    if trailing.is_some() && project.is_some() {
        return Err(RpcError::new(
            "usage",
            "--data after the verb cannot be combined with --project (put --data before the verb: it locates links.toml)",
            exit::USAGE,
        ));
    }
    Ok(trailing.or(data_flag))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Cli, Cmd, external_data, local_only};
    use crate::verbs::ScopeCmd;

    #[test]
    fn trailing_data_conflicts_with_project() {
        let err = external_data(Some("p"), Some("/x".into()), Some("/linked".into())).unwrap_err();
        assert_eq!(err.code, "usage");
        assert_eq!(
            external_data(None, Some("/x".into()), None).unwrap(),
            Some("/x".into())
        );
        assert_eq!(
            external_data(None, None, Some("/d".into())).unwrap(),
            Some("/d".into())
        );
    }

    #[test]
    fn oast_listen_is_local_only() {
        let cli = Cli::try_parse_from(["kage", "--remote", "127.0.0.1:9", "oast", "listen"])
            .expect("parses");
        assert_eq!(local_only(&cli), Some("oast listen"));
        let cli = Cli::try_parse_from(["kage", "oast", "listen"]).expect("parses");
        assert!(!super::read_only_ok(&cli.cmd));
    }

    #[test]
    fn session_emit_takes_kind_and_text() {
        let cli = Cli::try_parse_from(["kage", "session", "emit", "note", "hello there"])
            .expect("parses");
        assert!(matches!(
            cli.cmd,
            Cmd::Session(crate::verbs::SessionCmd::Emit { kind, line })
                if kind == "note" && line == "hello there"
        ));
    }

    #[test]
    fn history_is_a_registry_group() {
        let cli = Cli::try_parse_from(["kage", "history", "annotate", "x", "--hl", "red"])
            .expect("parses");
        assert!(
            matches!(&cli.cmd, Cmd::External(words) if words[..2] == ["history", "annotate"]),
            "history must reach the registry"
        );
    }

    #[test]
    fn scope_enforce_takes_a_boolish_value() {
        let cli = Cli::try_parse_from(["kage", "scope", "enforce", "off"]).expect("parses");
        assert!(matches!(
            cli.cmd,
            Cmd::Scope(ScopeCmd::Enforce { on: false })
        ));
        let cli = Cli::try_parse_from(["kage", "scope", "enforce", "on"]).expect("parses");
        assert!(matches!(
            cli.cmd,
            Cmd::Scope(ScopeCmd::Enforce { on: true })
        ));
        assert!(Cli::try_parse_from(["kage", "scope", "enforce", "maybe"]).is_err());
    }
}

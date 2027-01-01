//! `kage`: the agent-facing client of `kaged` (sessions, traffic views, exec, events), plus
//! standalone tools (`ca`, `fp`, `oast listen`).

// Doc comments on clap types are the CLI help text, where `<verb>` and `[ARGS]` are literal.
#![allow(rustdoc::broken_intra_doc_links, rustdoc::invalid_html_tags)]

mod client;
mod client_blob;
mod completions;
mod domain;
#[cfg(feature = "browser-fingerprint")]
mod fp;
mod links;
mod local;
mod mcp;
mod oast;
mod output;
mod plan;
mod project;
mod skill;
mod verbs;

use std::path::{Path, PathBuf};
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
    /// Project data directory, @NAME of a listed project (kage project ls) or @gui for the one
    /// the desktop app shows (default: KAGE_DATA, else the nearest kage-data/ above the working
    /// directory, else ./kage-data).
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
    /// Projects shared with the desktop app: list, show, open or forget.
    #[command(subcommand)]
    Project(project::ProjectCmd),
    /// The guide for agents: `show` prints it, `install` writes it where an agent loads skills.
    #[command(subcommand)]
    Skill(skill::SkillCmd),
    /// Print a shell completion script: bash, zsh, fish, elvish, powershell, nushell
    /// (`kage completions zsh > ~/.zfunc/_kage`).
    Completions {
        #[arg(value_enum)]
        shell: completions::Shell,
    },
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
    /// Trust the CA: Linux → the NSS shared DB, plus the system trust store with --system;
    /// macOS → the login Keychain (needs --keychain).
    Trust {
        #[arg(long)]
        keychain: bool,
        /// Linux: also the system trust store (needs root; runs sudo)
        #[arg(long)]
        system: bool,
    },
    /// Remove it: Linux → the NSS shared DB, plus the system trust store with --system;
    /// macOS → the login Keychain (needs --keychain). On Linux, profile starts stop re-adding it
    /// to NSS until `kage ca trust`.
    Untrust {
        #[arg(long)]
        keychain: bool,
        /// Linux: also the system trust store (needs root; runs sudo)
        #[arg(long)]
        system: bool,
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
    let matches = match cmd.after_help(help).try_get_matches() {
        Ok(m) => m,
        Err(e) => return exit_clap(e),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(e) => return exit_clap(e),
    };
    // Before any runtime thread exists: unshare(CLONE_NEWUSER) refuses a multithreaded process.
    if let Cmd::NetnsRun(a) = &cli.cmd {
        return ExitCode::from(local::netns_main(a));
    }
    let mut fmt = Fmt::pick(cli.json, cli.text);
    let mut explicit_json = cli.json;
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
    match rt.block_on(run(cli, &mut fmt, &mut explicit_json, &builtins)) {
        Ok(code) => ExitCode::from(code),
        Err(err) => ExitCode::from(output::error(explicit_json, &err)),
    }
}

fn explicit_json_in_iter<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut json = false;
    for arg in args {
        let arg = arg.as_ref();
        if arg == "--" {
            break;
        }
        if arg == "--text" {
            return false;
        }
        if arg == "--json" {
            json = true;
        }
    }
    json
}

fn explicit_json_in_args() -> bool {
    explicit_json_in_iter(std::env::args_os().skip(1))
}

/// A clap error as one line: the message with what it lists below it (the missing arguments,
/// the possible values), and its first tip as the hint, else the command's `--help`.
fn clap_error(e: clap::Error) -> RpcError {
    let text = e.to_string();
    let mut msg = String::new();
    let mut hint = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(usage) = line.strip_prefix("Usage:") {
            let verb: Vec<&str> = usage
                .split_whitespace()
                .take_while(|w| !w.starts_with(['[', '<', '-']))
                .collect();
            if hint.is_empty() && !verb.is_empty() {
                hint = format!("{} --help", verb.join(" "));
            }
            break;
        }
        if line.starts_with("For more information") {
            break;
        }
        if let Some(rest) = line.strip_prefix("tip:") {
            // "to pass '--x' as a value, use '-- --x'" is never what a wrong option meant.
            if hint.is_empty() && !rest.trim_start().starts_with("to pass ") {
                hint = rest.trim().to_owned();
            }
            continue;
        }
        let line = line.strip_prefix("error:").map_or(line, str::trim);
        if !line.is_empty() {
            if !msg.is_empty() {
                msg.push(' ');
            }
            msg.push_str(line);
        }
    }
    if msg.is_empty() {
        msg = text.replace('\n', " ");
    }
    RpcError::new("usage", msg, exit::USAGE).with_hint(hint)
}

fn exit_clap(e: clap::Error) -> ExitCode {
    use clap::error::ErrorKind;
    if matches!(
        e.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        e.exit();
    }
    let unknown_verb = e.kind() == ErrorKind::InvalidSubcommand;
    let mut err = clap_error(e);
    // `kage help` knows the built-in commands only.
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(("help", verb)) = words.split_first().map(|(w, v)| (w.as_str(), v))
        && unknown_verb
    {
        err.hint = format!("kage {} --help", verb.join(" "));
    }
    ExitCode::from(output::error(explicit_json_in_args(), &err))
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
        Cmd::Project(_) => Some("project"),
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
pub(crate) fn data_dir(flag: Option<&Path>) -> Result<PathBuf, RpcError> {
    if client::remote().is_some() {
        return Ok(PathBuf::new());
    }
    client::resolve_data(flag)
}

/// Resolves leading, trailing and environment `--idempotency-key`: trailing > leading > env,
/// refusing conflicting leading and trailing flags.
fn resolve_idempotency_key(
    leading: Option<&str>,
    trailing: Option<&str>,
    env: Option<&str>,
) -> Result<Option<String>, RpcError> {
    let leading = leading.filter(|k| !k.is_empty());
    let trailing = trailing.filter(|k| !k.is_empty());
    let env = env.filter(|k| !k.is_empty());
    if let (Some(l), Some(t)) = (leading, trailing)
        && l != t
    {
        return Err(usage("--idempotency-key given twice with different keys"));
    }
    Ok(trailing.or(leading).or(env).map(str::to_owned))
}

enum OastListenParse {
    Run(oast::OastArgs),
    Display(String),
}

fn parse_oast_listen(
    words: &[String],
    cli_json: bool,
    cli_text: bool,
) -> Result<OastListenParse, RpcError> {
    let mut l = match OastListen::try_parse_from(words[1..].iter()) {
        Ok(l) => l,
        Err(e)
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            return Ok(OastListenParse::Display(e.to_string()));
        }
        Err(e) => return Err(clap_error(e)),
    };
    if cli_text && l.args.json {
        return Err(usage("--json and --text cannot be combined"));
    }
    l.args.json |= cli_json;
    Ok(OastListenParse::Run(l.args))
}

#[derive(Debug, PartialEq, Eq)]
struct ExternalTarget {
    remote: Option<(String, Option<PathBuf>)>,
    project: Option<String>,
    data_flag: Option<PathBuf>,
}

/// Merges leading and trailing `--remote`, `--token-file`, `--project` and `--data` for
/// external registry verbs in one unified validation pass.
#[allow(clippy::too_many_arguments)]
fn resolve_external_target(
    lead_remote: Option<&str>,
    trail_remote: Option<&str>,
    lead_token_file: Option<&Path>,
    trail_token_file: Option<&Path>,
    lead_project: Option<&str>,
    trail_project: Option<&str>,
    lead_data: Option<&Path>,
    trail_data: Option<&Path>,
    words: &[String],
) -> Result<ExternalTarget, RpcError> {
    let lead_remote = lead_remote.filter(|a| !a.is_empty());
    let trail_remote = trail_remote.filter(|a| !a.is_empty());
    if let (Some(l), Some(t)) = (lead_remote, trail_remote)
        && l != t
    {
        return Err(usage("--remote given twice with different addresses"));
    }
    let remote = trail_remote.or(lead_remote);

    let lead_project = lead_project.filter(|p| !p.is_empty());
    let trail_project = trail_project.filter(|p| !p.is_empty());
    if let (Some(l), Some(t)) = (lead_project, trail_project)
        && l != t
    {
        return Err(usage("--project given twice with different links"));
    }
    let project = trail_project.or(lead_project);

    if remote.is_some() && project.is_some() {
        return Err(remote_refused("--project"));
    }
    if let Some(addr) = remote {
        if let Some(name) = local_verb(words) {
            return Err(remote_refused(name));
        }
        let token_file = trail_token_file.or(lead_token_file).map(Path::to_path_buf);
        return Ok(ExternalTarget {
            remote: Some((addr.to_owned(), token_file)),
            project: None,
            data_flag: None,
        });
    }
    if let Some(p) = project
        && local_verb(words).is_some()
    {
        return Err(read_only_refused(p));
    }
    let data_flag = external_data(
        project,
        trail_data.map(Path::to_path_buf),
        lead_data.map(Path::to_path_buf),
    )?;
    Ok(ExternalTarget {
        remote: None,
        project: project.map(str::to_owned),
        data_flag,
    })
}

fn resolve_project_data(data_flag: Option<&Path>, link: &str) -> Result<PathBuf, RpcError> {
    let Some(here) = client::find_data(data_flag)? else {
        return Err(RpcError::new(
            "not_found",
            format!("no project link {link:?}"),
            exit::NOT_FOUND,
        )
        .with_hint("kage link add PATH --as NAME; kage link ls"));
    };
    links::resolve(&here, link)
}

async fn run(
    cli: Cli,
    fmt: &mut Fmt,
    explicit_json: &mut bool,
    builtins: &[&str],
) -> Result<u8, RpcError> {
    let env_idem = std::env::var("KAGE_IDEMPOTENCY_KEY").ok();
    if let Cmd::External(words) = cli.cmd {
        if words.first().map(String::as_str) == Some("oast")
            && words.get(1).map(String::as_str) == Some("listen")
        {
            if cli.remote.as_deref().is_some_and(|a| !a.is_empty()) {
                if cli.project.as_deref().is_some_and(|p| !p.is_empty()) {
                    return Err(remote_refused("--project"));
                }
                return Err(remote_refused("oast listen"));
            }
            if let Some(p) = cli.project.as_deref().filter(|p| !p.is_empty()) {
                return Err(read_only_refused(p));
            }
            let parsed = match parse_oast_listen(&words, cli.json, cli.text) {
                Ok(p) => p,
                Err(err) => {
                    if !cli.text && explicit_json_in_iter(&words[1..]) {
                        *explicit_json = true;
                    }
                    return Err(err);
                }
            };
            return match parsed {
                OastListenParse::Display(text) => {
                    output::raw_line(&text);
                    Ok(exit::OK)
                }
                OastListenParse::Run(args) => {
                    if args.json {
                        *fmt = Fmt::Json;
                        *explicit_json = true;
                    }
                    legacy(oast::run(args).await)
                }
            };
        }
        let mut g = domain::Globals::default();
        let words = match domain::globals_into(words, &mut g) {
            Ok(words) => words,
            Err(err) => {
                if g.text {
                    *explicit_json = false;
                } else if g.json && !cli.text {
                    *explicit_json = true;
                }
                return Err(err);
            }
        };
        if (cli.json || g.json) && (cli.text || g.text) {
            *explicit_json = false;
            return Err(usage("--json and --text cannot be combined"));
        }
        if g.json {
            *fmt = Fmt::Json;
            *explicit_json = true;
        } else if g.text {
            *fmt = Fmt::Text;
        }
        if let Some(k) = resolve_idempotency_key(
            cli.idempotency_key.as_deref(),
            g.idempotency_key.as_deref(),
            env_idem.as_deref(),
        )? {
            client::set_idempotency_key(k);
        }
        let target = resolve_external_target(
            cli.remote.as_deref(),
            g.remote.as_deref(),
            cli.token_file.as_deref(),
            g.token_file.as_deref(),
            cli.project.as_deref(),
            g.project.as_deref(),
            cli.data.as_deref(),
            g.data.as_deref(),
            &words,
        )?;
        if let Some((addr, token_file)) = target.remote {
            client::set_remote(addr, remote_token(token_file.as_deref())?);
        }
        let mut data_flag = target.data_flag;
        if let Some(p) = target.project {
            data_flag = Some(resolve_project_data(data_flag.as_deref(), &p)?);
            client::set_read_only();
        }
        let key = client::session_key(g.session.as_deref().or(cli.session.as_deref()));
        return domain::run(*fmt, data_flag.as_deref(), key, words, builtins).await;
    }
    // No daemon, remote token or project needed.
    if let Cmd::Completions { shell } = cli.cmd {
        return completions::print(shell);
    }

    if let Some(k) =
        resolve_idempotency_key(cli.idempotency_key.as_deref(), None, env_idem.as_deref())?
    {
        client::set_idempotency_key(k);
    }
    if let Some(addr) = cli.remote.clone().filter(|a| !a.is_empty()) {
        if let Some(name) = local_only(&cli) {
            return Err(remote_refused(name));
        }
        client::set_remote(addr, remote_token(cli.token_file.as_deref())?);
    }
    let mut data_flag = cli.data.clone();
    if let Some(p) = cli.project.as_deref().filter(|p| !p.is_empty()) {
        if !read_only_ok(&cli.cmd) {
            return Err(read_only_refused(p));
        }
        data_flag = Some(resolve_project_data(data_flag.as_deref(), p)?);
        client::set_read_only();
    }
    match cli.cmd {
        Cmd::Ca { cmd } => ca(*explicit_json, cmd.as_ref()),
        #[cfg(feature = "browser-fingerprint")]
        Cmd::Fp(args) => legacy(fp::run(args).await),
        Cmd::Ref(args) => verbs::reference(*fmt, *explicit_json, args),
        Cmd::Skill(cmd) => skill::run(*fmt, *explicit_json, cmd),
        Cmd::Mcp(args) => {
            let data = data_dir(data_flag.as_deref())?;
            mcp::serve(data, args).await
        }
        Cmd::Link(cmd) => {
            let data = client::resolve_data(data_flag.as_deref())?;
            links::run(*fmt, &data, cmd)
        }
        Cmd::Project(cmd) => project::run(*fmt, data_flag.as_deref(), cmd),
        Cmd::Proxy(args) => verbs::proxy(data_flag.as_deref(), args),
        Cmd::Run(args) => local::run(data_flag.as_deref(), cli.session.as_deref(), args).await,
        Cmd::NetnsRun(_) => unreachable!("handled before the runtime starts"),
        Cmd::Plan(plan::PlanCmd::Check { file }) => plan::check(&file),
        Cmd::Plan(cmd) => {
            let data = data_dir(data_flag.as_deref())?;
            let key = client::session_key(cli.session.as_deref());
            plan::run(&data, key, cmd).await
        }
        Cmd::Daemon(verbs::DaemonCmd::Ls) => verbs::daemon_ls(*fmt),
        Cmd::Daemon(d @ (verbs::DaemonCmd::Status | verbs::DaemonCmd::Stop { .. })) => {
            let data = if client::remote().is_some() {
                PathBuf::new()
            } else {
                match client::find_data(data_flag.as_deref())? {
                    Some(p) => p,
                    None => return Err(client::no_daemon_err(data_flag.as_deref())),
                }
            };
            let key = client::session_key(cli.session.as_deref());
            verbs::run(*fmt, *explicit_json, &data, key, Cmd::Daemon(d)).await
        }
        Cmd::External(_) | Cmd::Completions { .. } => unreachable!("handled above"),
        cmd => {
            let data = data_dir(data_flag.as_deref())?;
            let key = client::session_key(cli.session.as_deref());
            verbs::run(*fmt, *explicit_json, &data, key, cmd).await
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
fn ca(explicit_json: bool, cmd: Option<&CaCmd>) -> Result<u8, RpcError> {
    if let Some(CaCmd::Trust { keychain, system } | CaCmd::Untrust { keychain, system }) = cmd {
        let macos = cfg!(target_os = "macos");
        let usage = if *system && !cfg!(target_os = "linux") {
            Some("--system is Linux only (macOS: --keychain)")
        } else if *keychain && !macos {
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
    legacy(ca_run(explicit_json, cmd))
}

fn ca_run(explicit_json: bool, cmd: Option<&CaCmd>) -> CliResult {
    use kage_daemon::ca;
    let user_ca = ca::ensure()?;
    let nss_db = || ca::nss_db_default().ok_or("HOME is not set: no NSS DB");
    match cmd {
        None if explicit_json => {
            output::value(Fmt::Json, &serde_json::json!({"cert": user_ca.cert}))
        }
        None => output::raw_line(&user_ca.cert.display().to_string()),
        Some(CaCmd::Status) => println!(
            "{}",
            serde_json::json!({"cert": user_ca.cert, "sha256": user_ca.sha256, "store": ca::status(&user_ca), "system": ca::system_status(&user_ca)})
        ),
        Some(CaCmd::Trust { system, .. }) => {
            if cfg!(target_os = "linux") {
                ca::nss_install(&nss_db()?, &user_ca)?;
            } else {
                ca::keychain_install(&user_ca)?;
            }
            if *system {
                ca::system_install(&user_ca)?;
                println!(
                    "{}",
                    serde_json::json!({"store": ca::status(&user_ca), "system": ca::system_status(&user_ca)})
                );
            } else {
                println!("{}", serde_json::to_string(&ca::status(&user_ca))?);
            }
        }
        Some(CaCmd::Untrust { system, .. }) => {
            if cfg!(target_os = "linux") {
                let removed = ca::nss_untrust(&nss_db()?, &user_ca)?;
                if *system {
                    let sys = ca::system_remove_all()?;
                    println!(
                        "{}",
                        serde_json::json!({"removed": removed, "system_removed": sys, "store": ca::status(&user_ca), "system": ca::system_status(&user_ca)})
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::json!({"removed": removed, "store": ca::status(&user_ca)})
                    );
                }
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
    fn clap_errors_collapse_to_one_line_with_hint() {
        let cmd = <Cli as clap::CommandFactory>::command();
        let e = cmd
            .try_get_matches_from(["kage", "ls", "--hots", "x"])
            .unwrap_err();
        let rpc = super::clap_error(e);
        assert_eq!(rpc.code, "usage");
        assert_eq!(rpc.exit, super::exit::USAGE);
        assert!(!rpc.message.contains('\n'), "{}", rpc.message);
        assert!(rpc.hint.contains("--host"), "{}", rpc.hint);

        // Without a similar name the hint is the command's own help.
        for (args, hint) in [
            (&["kage", "show", "ID", "--full"][..], "kage show --help"),
            (&["kage", "show"][..], "kage show --help"),
            (&["kage", "scope", "ls"][..], "kage scope --help"),
        ] {
            let e = <Cli as clap::CommandFactory>::command()
                .try_get_matches_from(args)
                .unwrap_err();
            assert_eq!(super::clap_error(e).hint, hint, "{args:?}");
        }

        // What clap lists on the lines below the message stays: it names the fix.
        for (args, listed) in [
            (&["kage", "link", "add", "x"][..], "--as <NAME>"),
            (&["kage", "env", "--shell", "zsh"][..], "sh, fish"),
            (&["kage", "session"][..], "open"),
        ] {
            let e = <Cli as clap::CommandFactory>::command()
                .try_get_matches_from(args)
                .unwrap_err();
            if e.kind() == clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
                continue;
            }
            let rpc = super::clap_error(e);
            assert!(
                rpc.message.contains(listed) && !rpc.message.contains("Usage"),
                "{args:?}: {}",
                rpc.message
            );
        }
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

    #[test]
    fn oast_listen_parses_help_and_merges_leading_json() {
        let words = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        let help = super::parse_oast_listen(&words("oast listen --help"), false, false)
            .expect("help succeeds");
        assert!(
            matches!(help, super::OastListenParse::Display(ref t) if t.contains("--server")),
            "expected help output"
        );
        let run = super::parse_oast_listen(
            &words("oast listen --server http://127.0.0.1:9"),
            true,
            false,
        )
        .expect("leading --json merges");
        assert!(matches!(run, super::OastListenParse::Run(ref a) if a.json));

        let err = super::parse_oast_listen(&words("oast listen --json"), false, true)
            .err()
            .expect("conflict");
        assert_eq!(err.code, "usage");
    }

    #[test]
    fn explicit_json_scan_honors_text_and_end_of_opts() {
        assert!(super::explicit_json_in_iter(["ls", "--json", "--bogus"]));
        assert!(!super::explicit_json_in_iter(["--json", "--text", "ls"]));
        assert!(!super::explicit_json_in_iter(["--text", "--json", "ls"]));
        assert!(!super::explicit_json_in_iter(["ls", "--", "--json"]));
        assert!(super::explicit_json_in_iter([
            "ls", "--json", "--", "--text"
        ]));
    }

    #[test]
    fn idempotency_key_precedence_and_conflict() {
        assert_eq!(
            super::resolve_idempotency_key(None, Some("cli"), Some("env")).unwrap(),
            Some("cli".to_owned())
        );
        assert_eq!(
            super::resolve_idempotency_key(Some("lead"), None, Some("env")).unwrap(),
            Some("lead".to_owned())
        );
        assert_eq!(
            super::resolve_idempotency_key(None, None, Some("env")).unwrap(),
            Some("env".to_owned())
        );
        assert_eq!(
            super::resolve_idempotency_key(Some("same"), Some("same"), Some("env")).unwrap(),
            Some("same".to_owned())
        );
        let err = super::resolve_idempotency_key(Some("a"), Some("b"), None).unwrap_err();
        assert_eq!(err.code, "usage");
    }

    #[test]
    fn external_target_enforces_remote_project_exclusion_and_token_file_merge() {
        let words = vec!["issue".to_owned(), "ls".to_owned()];
        // All 4 combinations of leading/trailing --remote + --project are refused.
        for (lr, tr, lp, tp) in [
            (Some("127.0.0.1:9"), None, Some("linkA"), None),
            (Some("127.0.0.1:9"), None, None, Some("linkA")),
            (None, Some("127.0.0.1:9"), Some("linkA"), None),
            (None, Some("127.0.0.1:9"), None, Some("linkA")),
        ] {
            let err =
                super::resolve_external_target(lr, tr, None, None, lp, tp, None, None, &words)
                    .unwrap_err();
            assert_eq!(err.code, "usage");
            assert!(err.message.contains("--project"), "{}", err.message);
        }

        // Leading --remote / KAGE_REMOTE + trailing --token-file keeps trailing token file.
        let t = super::resolve_external_target(
            Some("127.0.0.1:9"),
            None,
            Some(std::path::Path::new("/lead.tok")),
            Some(std::path::Path::new("/trail.tok")),
            None,
            None,
            None,
            None,
            &words,
        )
        .unwrap();
        assert_eq!(
            t.remote,
            Some((
                "127.0.0.1:9".to_owned(),
                Some(std::path::PathBuf::from("/trail.tok"))
            ))
        );

        // Conflicting --remote or --project values error cleanly.
        assert_eq!(
            super::resolve_external_target(
                Some("127.0.0.1:9"),
                Some("127.0.0.1:10"),
                None,
                None,
                None,
                None,
                None,
                None,
                &words,
            )
            .unwrap_err()
            .code,
            "usage"
        );
        assert_eq!(
            super::resolve_external_target(
                None,
                None,
                None,
                None,
                Some("a"),
                Some("b"),
                None,
                None,
                &words,
            )
            .unwrap_err()
            .code,
            "usage"
        );

        // Local-only `account share` is refused under both --remote and --project.
        let share = vec!["account".to_owned(), "share".to_owned()];
        assert_eq!(
            super::resolve_external_target(
                None,
                Some("127.0.0.1:9"),
                None,
                None,
                None,
                None,
                None,
                None,
                &share,
            )
            .unwrap_err()
            .code,
            "usage"
        );
        assert_eq!(
            super::resolve_external_target(
                None,
                None,
                None,
                None,
                None,
                Some("linkA"),
                None,
                None,
                &share,
            )
            .unwrap_err()
            .code,
            "read_only"
        );
    }
}

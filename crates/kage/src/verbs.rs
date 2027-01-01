//! Verbs that talk to `kaged`. Most are thin aliases over registry functions (`Call`).

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kage_rpc::paths::{DaemonPaths, Record, user_index_dir};
use kage_rpc::spawn::lock_held;
use kage_rpc::v0::ShutdownReq;
use kage_rpc::v1::{BlobReq, ExecReq, OpenSessionReq, SessionRef, WatchReq, exec_event};
use kage_rpc::{RpcError, exit};
use kage_view::{Handle, Kind};
use serde_json::{Map, Value, json};
use tokio_stream::StreamExt as _;

use crate::Cmd;
use crate::client::{self, Conn, connect};
use crate::output::{self, Fmt};

fn usage(msg: impl Into<String>) -> RpcError {
    RpcError::new("usage", msg, exit::USAGE)
}

fn rpc(s: tonic::Status) -> RpcError {
    RpcError::from_status(&s)
}

/// Inserts `k` when `v` is set.
fn put<T: Into<Value>>(m: &mut Map<String, Value>, k: &str, v: Option<T>) {
    if let Some(v) = v {
        m.insert(k.to_owned(), v.into());
    }
}

const LS_COLUMNS: &[(&str, &str)] = &[
    ("id", "ID"),
    ("m", "METHOD"),
    ("s", "STATUS"),
    ("len", "LEN"),
    ("url", "URL"),
    ("tag", "TAG"),
    ("edited", "EDITED"),
    ("dropped", "DROPPED"),
    ("hl", "HL"),
    ("note", "NOTE"),
];

const SEARCH_COLUMNS: &[(&str, &str)] = &[
    ("id", "ID"),
    ("m", "METHOD"),
    ("s", "STATUS"),
    ("url", "URL"),
    ("snip", "SNIPPET"),
];

const DEFAULT_LS_DROP: &[&str] = &["proto", "ip"];

fn parse_fields(raw: Option<Vec<String>>) -> Result<Option<Vec<String>>, RpcError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let fields: Vec<String> = raw
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if fields.is_empty() {
        return Err(usage("--fields needs at least one field name"));
    }
    Ok(Some(fields))
}

fn shape_rows(v: &mut Value, fields: Option<&[String]>, drop_default: &[&str]) {
    let Some(items) = v.get_mut("items").and_then(Value::as_array_mut) else {
        return;
    };
    for it in items {
        let Some(obj) = it.as_object_mut() else {
            continue;
        };
        if let Some(keep) = fields {
            obj.retain(|k, _| keep.iter().any(|f| f == k));
        } else {
            for k in drop_default {
                obj.remove(*k);
            }
        }
    }
}

fn print_rows(
    fmt: Fmt,
    mut v: Value,
    fields: Option<&[String]>,
    drop_default: &[&str],
    defaults: &[(&str, &str)],
) {
    shape_rows(&mut v, fields, drop_default);
    if let Some(keep) = fields {
        let heads: Vec<String> = keep
            .iter()
            .map(|f| {
                defaults
                    .iter()
                    .find(|(k, _)| *k == f.as_str())
                    .map_or_else(|| f.to_ascii_uppercase(), |(_, h)| (*h).to_owned())
            })
            .collect();
        let cols: Vec<(&str, &str)> = keep
            .iter()
            .map(String::as_str)
            .zip(heads.iter().map(String::as_str))
            .collect();
        output::page(fmt, &v, &cols);
    } else {
        output::page(fmt, &v, defaults);
    }
}

#[derive(clap::Subcommand)]
pub(crate) enum SessionCmd {
    /// Open a session (prints its handle and tag).
    Open {
        /// Parent session handle: the child gets its own traffic tag.
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// Scope view: in (default) or all.
        #[arg(long)]
        scope: Option<String>,
        /// Read-only session (only `reads` functions).
        #[arg(long)]
        ro: bool,
        /// Print only the handle.
        #[arg(short, long)]
        quiet: bool,
    },
    /// Live sessions.
    Ls,
    /// This session's details.
    Info,
    /// Close a session (default: this one); held items are forwarded, exec state dropped.
    Close { handle: Option<String> },
    /// Set a session setting: kage session set scope=all.
    Set { kv: String },
    /// Post an event to this session's stream (KAGE-EVENT <kind> <text>).
    Emit {
        kind: String,
        /// One line of text.
        #[arg(value_name = "TEXT")]
        line: String,
    },
}

#[derive(clap::Args)]
pub(crate) struct ExecArgs {
    /// Script source.
    #[arg(short = 'e', long = "eval", conflicts_with = "file")]
    code: Option<String>,
    /// Script file, or `-` for stdin.
    file: Option<PathBuf>,
    /// Wall-clock budget in seconds (default 30, max 120).
    #[arg(long, default_value_t = 30)]
    timeout: u32,
    /// Operation budget (default 1M, max 50M).
    #[arg(long, default_value_t = 1_000_000)]
    max_ops: u64,
    /// Drop this session's persisted variables and functions first.
    #[arg(long)]
    reset: bool,
}

#[derive(clap::Args)]
pub(crate) struct RefArgs {
    /// What you want to do, e.g. "send as persona".
    query: Vec<String>,
    #[arg(long, default_value_t = 20)]
    limit: usize,
    /// Print api.md (every function and type).
    #[arg(long)]
    dump: bool,
    /// Write .d.rhai editor definitions into DIR.
    #[arg(long, value_name = "DIR")]
    defs: Option<PathBuf>,
    /// Print JSON Schemas of the argument objects (every function, or those whose name
    /// contains the query words).
    #[arg(long)]
    schema: bool,
}

#[derive(clap::Args)]
pub(crate) struct WatchArgs {
    /// Only these event kinds (comma-separated).
    #[arg(long, value_delimiter = ',')]
    types: Vec<String>,
    /// Print event lines (`KAGE-EVENT …`) instead of JSON.
    #[arg(long)]
    lines: bool,
    /// in (default: the session's view) or all.
    #[arg(long)]
    scope: Option<String>,
    /// Replay persisted events after this sequence number first.
    #[arg(long, default_value_t = 0)]
    since: i64,
    /// Also coalesced exchange batch lines (at most one per 10 s).
    #[arg(long)]
    exchanges: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Shell {
    Sh,
    Fish,
}

#[derive(clap::Args)]
pub(crate) struct LsArgs {
    /// Substring of host or host:port; several with commas.
    #[arg(long)]
    host: Option<String>,
    /// HTTP method; several with commas.
    #[arg(long)]
    method: Option<String>,
    /// 200, 2xx, >=400 or 400-403.
    #[arg(long)]
    status: Option<String>,
    /// URL path substring.
    #[arg(long)]
    path: Option<String>,
    /// proxy, repeater, intruder, authz, sequencer, scanner, spider, macro, import, api or dns.
    #[arg(long)]
    origin: Option<String>,
    /// Exact source tag (agent-<session>, profile-<name>).
    #[arg(long)]
    tag: Option<String>,
    /// Unix seconds or an age like 10m.
    #[arg(long)]
    since: Option<String>,
    /// Upper time bound: unix seconds or an age like 10m.
    #[arg(long)]
    until: Option<String>,
    /// Rust regex over URL, headers and decoded bodies.
    #[arg(long)]
    regex: Option<String>,
    /// With --regex: req, res or any.
    #[arg(long = "in")]
    side: Option<String>,
    /// URL, heads or body text (a scan of the newest rows; with --reveal: id, URL, method,
    /// content type or body via the unredacted FTS index). `--text` is the output format flag.
    #[arg(long)]
    query: Option<String>,
    #[arg(short = 'n', long, visible_alias = "size", default_value_t = 20)]
    limit: i64,
    /// Only keep these row fields (comma-separated): id, t, m (method), url, s (status), ct, len,
    /// o (origin), tag, parent, hl, note, …
    #[arg(long, value_delimiter = ',')]
    fields: Option<Vec<String>>,
    /// meta.next of the previous page.
    #[arg(long)]
    cursor: Option<String>,
    /// in (default view), out or all.
    #[arg(long)]
    scope: Option<String>,
    /// Body text (as text; ≥ 3 chars).
    #[arg(long)]
    body: Option<String>,
    /// Hide intruder, authz, sequencer and scanner probes.
    #[arg(long)]
    exclude_probes: bool,
    /// Search unredacted credential headers (audited).
    #[arg(long)]
    reveal: bool,
    /// Highlight: a color, any or none.
    #[arg(long)]
    hl: Option<String>,
    /// Note contains this (any, none).
    #[arg(long)]
    note: Option<String>,
    /// Query: host:a status:4xx resp:"token" hl:red … with AND OR NOT ( ) (see `kage ref history.ls`).
    #[arg(long)]
    q: Option<String>,
    /// How bare words in --q match: a JSON object {regex, case, negative, deep}.
    #[arg(long)]
    q_opts: Option<String>,
    /// Skip totals (faster paging).
    #[arg(long)]
    no_count: bool,
}

#[derive(clap::Args)]
pub(crate) struct ShowArgs {
    /// Exchange id or kage:// handle (kage://ex/…, kage://out/…).
    id: String,
    /// req, resp or both.
    #[arg(long)]
    part: Option<String>,
    /// Only lines matching this regex.
    #[arg(long)]
    grep: Option<String>,
    /// Context lines around --grep matches.
    #[arg(short = 'C', long = "context")]
    context: Option<i64>,
    /// Byte range A:B of the body.
    #[arg(long)]
    range: Option<String>,
    /// Body bytes per side (default 2048, max 65536).
    #[arg(long)]
    max: Option<i64>,
    /// all, key or none.
    #[arg(long)]
    headers: Option<String>,
    /// The version before Intercept, rules and hooks: the request as the client sent it.
    #[arg(long, conflicts_with = "edited")]
    original: bool,
    /// The version after them: the response as the client got it.
    #[arg(long)]
    edited: bool,
    /// Show credential headers unredacted.
    #[arg(long)]
    reveal: bool,
    /// Do not undo Content-Encoding.
    #[arg(long)]
    encoded: bool,
    /// Show the binary summary instead of a decoded grpc/protobuf/msgpack view.
    #[arg(long)]
    plain: bool,
    /// FileDescriptorSet for typed protobuf/grpc decoding.
    #[arg(long)]
    proto: Option<PathBuf>,
    /// Fully-qualified message name of protobuf bodies (with --proto).
    #[arg(long)]
    message: Option<String>,
    /// Write the raw body bytes (no view) to stdout or --out.
    #[arg(long)]
    raw: bool,
    /// With --raw: read the blob file directly (same host) instead of through the socket.
    #[arg(long, requires = "raw")]
    local: bool,
    /// With --raw: write to this file.
    #[arg(short, long, requires = "raw")]
    out: Option<PathBuf>,
}

impl ShowArgs {
    /// `--raw --local`: the blob file is read on this machine.
    pub(crate) fn raw_local(&self) -> bool {
        self.raw && self.local
    }
}

#[derive(clap::Args)]
pub(crate) struct SearchArgs {
    /// At least 3 characters (optional with --regex).
    #[arg(value_name = "TEXT")]
    needle: Option<String>,
    /// Host substring.
    #[arg(long)]
    host: Option<String>,
    /// req, resp or any.
    #[arg(long = "in", alias = "part")]
    side: Option<String>,
    /// Rust regex over URL, headers and decoded bodies.
    #[arg(long)]
    regex: Option<String>,
    /// Unix seconds or an age like 10m.
    #[arg(long)]
    since: Option<String>,
    /// Upper time bound: unix seconds or an age like 10m.
    #[arg(long)]
    until: Option<String>,
    #[arg(short = 'n', long, default_value_t = 20)]
    limit: i64,
    #[arg(long)]
    cursor: Option<String>,
    #[arg(long)]
    scope: Option<String>,
    /// Search unredacted credential headers (audited).
    #[arg(long)]
    reveal: bool,
    /// Only keep these row fields (comma-separated, e.g. id,m,url,s,snip).
    #[arg(long, value_delimiter = ',')]
    fields: Option<Vec<String>>,
}

#[derive(clap::Args)]
pub(crate) struct MapArgs {
    /// Host substring.
    #[arg(long)]
    host: Option<String>,
    /// Path prefix.
    #[arg(long)]
    prefix: Option<String>,
    /// in (default view), out or all.
    #[arg(long)]
    scope: Option<String>,
}

#[derive(clap::Subcommand)]
pub(crate) enum ScopeCmd {
    /// Rules, lock and epoch.
    Show,
    /// Add a rule (exclude rules win).
    Add {
        rule: String,
        #[arg(long)]
        exclude: bool,
    },
    /// Remove a rule.
    Rm {
        rule: String,
        #[arg(long)]
        exclude: bool,
    },
    /// Whether a URL or host is in scope, and why.
    Check { url: String },
    /// Turn agent egress enforcement on or off (scope.toml `enforce`).
    Enforce {
        #[arg(action = clap::ArgAction::Set, value_parser = clap::builder::BoolishValueParser::new())]
        on: bool,
    },
    /// Scope edits, newest first.
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
}

#[derive(clap::Subcommand)]
pub(crate) enum DaemonCmd {
    /// The project's kaged (does not start one).
    Status,
    /// Stop the project's kaged; refused while other sessions have work unless --force.
    Stop {
        #[arg(long)]
        force: bool,
    },
    /// Every running kaged of this user.
    Ls,
}

/// `kage proxy`: listener flags for a foreground (user-run) kaged.
#[derive(clap::Args)]
pub(crate) struct ProxyArgs {
    /// Everything after `proxy` is passed to kaged (e.g. --listen 127.0.0.1:8080 --socks5 …).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

/// `kage proxy` → `exec kaged --data <dir> …` (refuses with exit 4 when a kaged already
/// holds the data directory).
pub(crate) fn proxy(data: Option<&Path>, args: ProxyArgs) -> Result<u8, RpcError> {
    let data = client::resolve_data(data)?;
    let paths = DaemonPaths::new(&data);
    if lock_held(&paths) {
        let who = Record::read(&paths.record).map_or_else(
            |_| "a kaged".to_owned(),
            |r| {
                format!(
                    "kaged pid {} ({}, proxy {})",
                    r.pid,
                    if r.managed { "managed" } else { "user-run" },
                    r.proxy_addr
                )
            },
        );
        return Err(RpcError::new(
            "daemon_running",
            format!("{who} already serves {}", data.display()),
            exit::DAEMON,
        )
        .with_hint("use it, or stop it first: kage daemon stop"));
    }
    let exe = std::env::var_os("KAGED")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(|d| d.join("kaged")))
                .filter(|p| p.is_file())
        })
        .unwrap_or_else(|| PathBuf::from("kaged"));
    use std::os::unix::process::CommandExt as _;
    let err = std::process::Command::new(&exe)
        .arg("--data")
        .arg(&data)
        .args(&args.args)
        .exec();
    Err(RpcError::new(
        "daemon_start",
        format!("exec {}: {err}", exe.display()),
        exit::DAEMON,
    ))
}

/// `kage ref`: local, no daemon needed.
pub(crate) fn reference(fmt: Fmt, explicit_json: bool, a: RefArgs) -> Result<u8, RpcError> {
    if let Some(dir) = a.defs {
        std::fs::create_dir_all(&dir)
            .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?;
        let path = dir.join("kage.d.rhai");
        std::fs::write(&path, kage_daemon::definitions())
            .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?;
        output::value(fmt, &json!({"written": path}));
        return Ok(exit::OK);
    }
    if a.dump {
        output::text_or_json(explicit_json, &kage_daemon::api_dump());
        return Ok(exit::OK);
    }
    if a.schema {
        let words: Vec<String> = a.query.iter().map(|w| w.to_ascii_lowercase()).collect();
        let mut out = serde_json::Map::new();
        for d in kage_daemon::functions() {
            if words.iter().all(|w| d.name.contains(w.as_str())) {
                out.insert(
                    d.name.clone(),
                    json!({"description": d.doc, "effect": d.effect, "input_schema": d.json_schema()}),
                );
            }
        }
        output::value(fmt, &Value::Object(out));
        return Ok(exit::OK);
    }
    if a.query.is_empty() {
        return Err(usage("kage ref <query> (or --dump)").with_hint(
            "say what you want to do: kage ref \"replay as another user\"; kage skill show prints the guide",
        ));
    }
    output::text_or_json(
        explicit_json,
        &kage_daemon::reference(&a.query.join(" "), a.limit),
    );
    Ok(exit::OK)
}

fn read_source(a: &ExecArgs) -> Result<String, RpcError> {
    if let Some(c) = &a.code {
        return Ok(c.clone());
    }
    match a.file.as_deref() {
        None => Err(usage("kage exec -e CODE | FILE | - (stdin)")),
        Some(p) if p == Path::new("-") => {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| RpcError::new("io", format!("read stdin: {e}"), exit::RUNTIME))?;
            Ok(s)
        }
        Some(p) => std::fs::read_to_string(p).map_err(|e| {
            usage(format!("read {}: {e}", p.display())).with_hint(
                "the argument is a file name, without @; code goes to kage exec -e 'CODE', or to kage exec - on stdin",
            )
        }),
    }
}

fn parse_kv(kv: &str) -> Result<(String, String), RpcError> {
    let (k, v) = kv.split_once('=').ok_or_else(|| usage("want key=value"))?;
    Ok((k.trim().to_owned(), v.trim().to_owned()))
}

/// Runs a daemon verb.
pub(crate) async fn run(
    fmt: Fmt,
    explicit_json: bool,
    data: &Path,
    key: String,
    cmd: Cmd,
) -> Result<u8, RpcError> {
    if let Cmd::Daemon(d) = &cmd {
        return daemon(fmt, data, key, d).await;
    }
    if let Cmd::Watch(w) = cmd {
        return tokio::select! {
            r = watch(fmt, explicit_json, data, key, w) => r,
            () = output::stdout_closed() => Ok(exit::OK),
        };
    }
    let mut c = connect(data, key, true).await?;
    match cmd {
        Cmd::Session(s) => session(fmt, &mut c, s).await,
        Cmd::Exec(a) => exec(fmt, explicit_json, &mut c, a).await,
        Cmd::Call { func, args } => {
            let args: Value = match args.as_deref() {
                None | Some("") => json!({}),
                Some(raw) => serde_json::from_str(raw)
                    .map_err(|e| usage(format!("arguments are not JSON: {e}")))?,
            };
            let v = c.call(&func, args).await?;
            output::value(fmt, &v);
            Ok(pending_code(&v))
        }
        Cmd::Env { shell } => env(explicit_json, &mut c, shell).await,
        Cmd::Ls(a) => {
            let a = *a;
            let mut m = Map::new();
            put(&mut m, "host", a.host);
            put(&mut m, "method", a.method);
            put(&mut m, "status", a.status);
            put(&mut m, "path", a.path);
            put(&mut m, "origin", a.origin);
            put(&mut m, "tag", a.tag);
            put(&mut m, "since", a.since);
            put(&mut m, "until", a.until);
            put(&mut m, "regex", a.regex);
            put(&mut m, "in", a.side);
            put(&mut m, "text", a.query);
            put(&mut m, "cursor", a.cursor);
            put(&mut m, "scope", a.scope);
            put(&mut m, "body", a.body);
            put(&mut m, "hl", a.hl);
            put(&mut m, "note", a.note);
            put(&mut m, "q", a.q);
            if let Some(o) = a.q_opts {
                match serde_json::from_str::<Value>(&o) {
                    Ok(v @ Value::Object(_)) => {
                        m.insert("q_opts".into(), v);
                    }
                    _ => return Err(usage("--q-opts wants a JSON object")),
                }
            }
            if a.no_count {
                m.insert("count".into(), false.into());
            }
            if a.exclude_probes {
                m.insert("exclude_probes".into(), true.into());
            }
            if a.reveal {
                m.insert("reveal".into(), true.into());
            }
            let fields = parse_fields(a.fields)?;
            m.insert("limit".into(), a.limit.into());
            let v = c.call("history.ls", Value::Object(m)).await?;
            print_rows(fmt, v, fields.as_deref(), DEFAULT_LS_DROP, LS_COLUMNS);
            Ok(exit::OK)
        }
        Cmd::Show(a) => show(fmt, explicit_json, &mut c, a).await,
        Cmd::Search(a) => {
            let fields = parse_fields(a.fields)?;
            let mut m = Map::new();
            put(&mut m, "text", a.needle);
            put(&mut m, "host", a.host);
            put(&mut m, "in", a.side);
            put(&mut m, "regex", a.regex);
            put(&mut m, "since", a.since);
            put(&mut m, "until", a.until);
            put(&mut m, "cursor", a.cursor);
            put(&mut m, "scope", a.scope);
            if a.reveal {
                m.insert("reveal".into(), true.into());
            }
            m.insert("limit".into(), a.limit.into());
            let v = c.call("history.search", Value::Object(m)).await?;
            print_rows(fmt, v, fields.as_deref(), &[], SEARCH_COLUMNS);
            Ok(exit::OK)
        }
        Cmd::Map(a) => {
            let mut m = Map::new();
            put(&mut m, "host", a.host);
            put(&mut m, "prefix", a.prefix);
            put(&mut m, "scope", a.scope);
            let mut v = c.call("history.map", Value::Object(m)).await?;
            if let Some(nodes) = v.get_mut("nodes").map(Value::take) {
                v["items"] = nodes;
            }
            output::page(
                fmt,
                &v,
                &[
                    ("k", "KIND"),
                    ("key", "KEY"),
                    ("m", "METHODS"),
                    ("s", "STATUSES"),
                    ("n", "N"),
                ],
            );
            Ok(exit::OK)
        }
        Cmd::Scope(s) => {
            let (func, args) = match s {
                ScopeCmd::Show => ("scope.show", json!({})),
                ScopeCmd::Add { rule, exclude } => {
                    ("scope.add", json!({"rule": rule, "exclude": exclude}))
                }
                ScopeCmd::Rm { rule, exclude } => {
                    ("scope.rm", json!({"rule": rule, "exclude": exclude}))
                }
                ScopeCmd::Check { url } => ("scope.check", json!({"url": url})),
                ScopeCmd::Enforce { on } => ("scope.enforce", json!({"on": on})),
                ScopeCmd::Audit { limit } => ("scope.audit", json!({"limit": limit})),
            };
            let v = c.call(func, args).await?;
            if func == "scope.audit" {
                output::page(
                    fmt,
                    &v,
                    &[
                        ("t", "TIME"),
                        ("session", "SESSION"),
                        ("action", "ACTION"),
                        ("rule", "RULE"),
                        ("epoch", "EPOCH"),
                    ],
                );
            } else {
                output::value(fmt, &v);
            }
            Ok(exit::OK)
        }
        other => Err(usage(format!("unsupported here: {}", cmd_name(&other)))),
    }
}

/// Exit 5 for `{pending: true}` results (wait again), else 0.
fn pending_code(v: &Value) -> u8 {
    if v.get("pending").and_then(Value::as_bool) == Some(true) {
        exit::PENDING
    } else {
        exit::OK
    }
}

fn cmd_name(c: &Cmd) -> &'static str {
    match c {
        Cmd::Ca { .. } => "ca",
        Cmd::Proxy(_) => "proxy",
        Cmd::Ref(_) => "ref",
        Cmd::Skill(_) => "skill",
        _ => "this verb",
    }
}

async fn session(fmt: Fmt, c: &mut Conn, s: SessionCmd) -> Result<u8, RpcError> {
    match s {
        SessionCmd::Open {
            parent,
            name,
            scope,
            ro,
            quiet,
        } => {
            // A linked (read-only) project only ever opens read-only sessions.
            let ro = ro || crate::client::read_only();
            // Without --parent/--name, `open` returns this invocation's (implicit) session.
            let explicit = parent.is_some() || name.is_some() || ro;
            let sess = c
                .open_session(OpenSessionReq {
                    key: if explicit {
                        String::new()
                    } else {
                        c.session.clone()
                    },
                    parent: parent.unwrap_or_default(),
                    name: name.unwrap_or_default(),
                    scope: scope.unwrap_or_default(),
                    ro,
                    reuse: !explicit,
                })
                .await?;
            if quiet {
                output::text(&sess.handle);
            } else {
                output::value(
                    fmt,
                    &json!({"session": sess.handle, "tag": sess.tag, "scope": sess.scope, "created": sess.created}),
                );
            }
        }
        SessionCmd::Ls => {
            let v = c.call("session.ls", json!({})).await?;
            output::page(
                fmt,
                &v,
                &[
                    ("handle", "HANDLE"),
                    ("name", "NAME"),
                    ("tag", "TAG"),
                    ("key", "KEY"),
                    ("scope", "SCOPE"),
                    ("parent", "PARENT"),
                    ("expires_at", "EXPIRES"),
                ],
            );
        }
        SessionCmd::Info => {
            let v = c.call("session.info", json!({})).await?;
            output::value(fmt, &v);
        }
        SessionCmd::Close { handle } => {
            let r = c
                .api
                .close_session(SessionRef {
                    session: handle.unwrap_or_else(|| c.session.clone()),
                })
                .await
                .map_err(rpc)?
                .into_inner();
            if !r.closed {
                return Err(RpcError::new(
                    "not_found",
                    "no such live session",
                    exit::NOT_FOUND,
                ));
            }
            output::value(fmt, &json!({"closed": true}));
        }
        SessionCmd::Set { kv } => {
            let (k, v) = parse_kv(&kv)?;
            let out = c.call("session.set", json!({"key": k, "value": v})).await?;
            output::value(fmt, &out);
        }
        SessionCmd::Emit { kind, line } => {
            let out = c
                .call("session.emit", json!({"kind": kind, "text": line}))
                .await?;
            output::value(fmt, &out);
        }
    }
    Ok(exit::OK)
}

async fn exec(fmt: Fmt, explicit_json: bool, c: &mut Conn, a: ExecArgs) -> Result<u8, RpcError> {
    let source = read_source(&a)?;
    let mut stream = c
        .api
        .exec(ExecReq {
            session: c.session.clone(),
            source,
            max_ops: a.max_ops,
            timeout_secs: a.timeout,
            reset: a.reset,
        })
        .await
        .map_err(rpc)?
        .into_inner();
    while let Some(ev) = stream.next().await {
        match ev.map_err(rpc)?.ev {
            Some(exec_event::Ev::Print(line)) => {
                if explicit_json {
                    output::value(Fmt::Json, &json!({"print": line}));
                } else {
                    output::text(&line);
                }
            }
            Some(exec_event::Ev::ResultJson(j)) => {
                let v: Value = serde_json::from_str(&j).unwrap_or(Value::String(j));
                output::value(fmt, &v);
                return Ok(pending_code(&v));
            }
            Some(exec_event::Ev::Error(e)) => {
                return Err(RpcError {
                    code: e.code,
                    message: e.message,
                    hint: e.hint,
                    exit: u8::try_from(e.exit).unwrap_or(exit::SCRIPT),
                });
            }
            None => {}
        }
    }
    Err(RpcError::new(
        "daemon_unavailable",
        "exec stream ended without a result",
        exit::DAEMON,
    ))
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Says which hosts go around the proxy `kage env` sets: their traffic is missing from the
/// history without any error.
fn no_proxy_note() -> Option<String> {
    let hosts = ["no_proxy", "NO_PROXY"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))?;
    Some(format!(
        "NO_PROXY is set: requests to {hosts} go around Kage and are not recorded (unset NO_PROXY no_proxy)"
    ))
}

async fn env(explicit_json: bool, c: &mut Conn, shell: Shell) -> Result<u8, RpcError> {
    if let Some(note) = no_proxy_note() {
        eprintln!("kage: {note}");
    }
    let sess = c
        .open_session(OpenSessionReq {
            key: c.session.clone(),
            reuse: true,
            ..OpenSessionReq::default()
        })
        .await?;
    let addr = c.hello.proxy_addr.trim_start_matches("http://").to_owned();
    let proxy = format!("http://k:{}@{addr}", sess.tag);
    let ca = c.hello.ca_cert.clone();
    let vars = [
        (
            "KAGE_DATA",
            c.local_paths("kage env")?.data.display().to_string(),
        ),
        ("KAGE_SESSION", sess.handle.clone()),
        ("HTTP_PROXY", proxy.clone()),
        ("HTTPS_PROXY", proxy.clone()),
        ("http_proxy", proxy.clone()),
        ("https_proxy", proxy),
        ("SSL_CERT_FILE", ca.clone()),
        ("CURL_CA_BUNDLE", ca.clone()),
        ("REQUESTS_CA_BUNDLE", ca.clone()),
        ("NODE_EXTRA_CA_CERTS", ca),
    ];
    if explicit_json {
        let vars: Map<String, Value> = vars
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.into()))
            .collect();
        output::value(Fmt::Json, &Value::Object(vars));
        return Ok(exit::OK);
    }
    let mut s = String::new();
    for (k, v) in vars {
        match shell {
            Shell::Sh => s.push_str(&format!("export {k}={}\n", sh_quote(&v))),
            Shell::Fish => s.push_str(&format!("set -gx {k} {};\n", sh_quote(&v))),
        }
    }
    output::text(&s);
    Ok(exit::OK)
}

fn out_range_arg(a: &ShowArgs) -> Result<Option<String>, RpcError> {
    let unsupported = [
        (a.part.is_some(), "--part"),
        (a.headers.is_some(), "--headers"),
        (a.original, "--original"),
        (a.edited, "--edited"),
        (a.reveal, "--reveal"),
        (a.encoded, "--encoded"),
        (a.plain, "--plain"),
        (a.proto.is_some(), "--proto"),
        (a.message.is_some(), "--message"),
        (a.local, "--local"),
    ];
    for (set, flag) in unsupported {
        if set {
            return Err(
                usage(format!("kage show kage://out/ does not support {flag}")).with_hint(
                    "supported: --raw [--out FILE], --max N, --range A:B, --grep REGEX [-C N]",
                ),
            );
        }
    }
    if a.raw && a.grep.is_some() {
        return Err(usage("--raw cannot be combined with --grep"));
    }
    if a.context.is_some() && a.grep.is_none() {
        return Err(usage("--context requires --grep"));
    }
    if let Some(c) = a.context
        && c < 0
    {
        return Err(usage("--context must be >= 0"));
    }
    if a.range.is_some() && a.max.is_some() {
        return Err(usage("--range cannot be combined with --max"));
    }
    if let Some(max) = a.max {
        if max <= 0 {
            return Err(usage("--max must be positive"));
        }
        return Ok(Some(format!("0:{max}")));
    }
    if let Some(r) = &a.range {
        return Ok(Some(r.clone()));
    }
    if a.raw || a.grep.is_some() {
        return Ok(Some("0:".to_owned()));
    }
    Ok(None)
}

async fn show_out(
    explicit_json: bool,
    c: &mut Conn,
    h: Handle,
    a: ShowArgs,
) -> Result<u8, RpcError> {
    let range = out_range_arg(&a)?;
    let mut m = Map::new();
    m.insert("id".into(), h.to_string().into());
    put(&mut m, "range", range);
    let v = c.call("out.read", Value::Object(m)).await?;
    let text = v.get("text").and_then(Value::as_str).unwrap_or_default();
    if a.raw {
        let mut sink: Box<dyn std::io::Write> = match &a.out {
            Some(p) => Box::new(std::fs::File::create(p).map_err(|e| {
                RpcError::new("io", format!("{}: {e}", p.display()), exit::RUNTIME)
            })?),
            None => Box::new(std::io::stdout().lock()),
        };
        output::raw_bytes(&mut *sink, text.as_bytes())?;
        return Ok(exit::OK);
    }
    if let Some(pattern) = a.grep.as_deref() {
        let re =
            regex::Regex::new(pattern).map_err(|e| usage(format!("invalid --grep regex: {e}")))?;
        let ctx = usize::try_from(a.context.unwrap_or(2)).unwrap_or(2);
        let pretty = kage_view::pretty_for_grep(text, &re);
        let hay = pretty.as_deref().unwrap_or(text);
        let (hits, _) = kage_view::grep_lines(hay, &re, ctx);
        output::text_or_json(explicit_json, &hits);
        return Ok(exit::OK);
    }
    output::text_or_json(explicit_json, text);
    let total = v.get("total").and_then(Value::as_u64).unwrap_or(0);
    let off = v.get("offset").and_then(Value::as_u64).unwrap_or(0);
    if off + text.len() as u64 > 0 && off + (text.len() as u64) < total {
        eprintln!(
            "kage: {}/{total} bytes shown; next: --range {}:",
            text.len(),
            off + text.len() as u64
        );
    }
    Ok(exit::OK)
}

async fn show(
    fmt: Fmt,
    explicit_json: bool,
    c: &mut Conn,
    mut a: ShowArgs,
) -> Result<u8, RpcError> {
    // `kage://@proj/ex/…`: the linked project's kaged serves it, read-only.
    if let Ok(mut h) = Handle::id_of(&a.id, Kind::Exchange)
        && let Some(p) = h.project.take()
    {
        let data = crate::links::resolve(&c.local_paths("kage://@project handles")?.data, &p)?;
        crate::client::set_read_only();
        let mut other = connect(&data, format!("link:{p}"), true).await?;
        a.id = h.to_string();
        return Box::pin(show(fmt, explicit_json, &mut other, a)).await;
    }
    if let Ok(h) = Handle::id_of(&a.id, Kind::Output)
        && a.id.starts_with("kage://out/")
    {
        return show_out(explicit_json, c, h, a).await;
    }
    let version = match (a.original, a.edited) {
        (true, _) => Some("original"),
        (_, true) => Some("edited"),
        _ => None,
    };
    if let Some(v) = version {
        let mut h = Handle::id_of(&a.id, Kind::Exchange).map_err(|e| usage(e.to_string()))?;
        h.version = Some(v.to_owned());
        a.id = h.to_string();
    }
    if a.raw {
        return show_raw(c, a).await;
    }
    let mut m = Map::new();
    m.insert("id".into(), a.id.into());
    put(&mut m, "part", a.part);
    put(&mut m, "grep", a.grep);
    put(&mut m, "context", a.context);
    put(&mut m, "range", a.range);
    put(&mut m, "max", a.max);
    put(&mut m, "headers", a.headers);
    m.insert("reveal".into(), a.reveal.into());
    m.insert("raw".into(), a.encoded.into());
    m.insert("plain".into(), a.plain.into());
    if let Some(p) = a.proto {
        // A remote kaged reads its own files: the path goes as written.
        let p = if crate::client::remote().is_some() {
            p
        } else {
            std::path::absolute(&p).unwrap_or(p)
        };
        m.insert("proto".into(), p.display().to_string().into());
    }
    put(&mut m, "message", a.message);
    let v = c.call("history.show", Value::Object(m)).await?;
    let _ = fmt;
    let text = v.get("text").and_then(Value::as_str).unwrap_or_default();
    output::text_or_json(explicit_json, text);
    Ok(exit::OK)
}

async fn show_raw(c: &mut Conn, a: ShowArgs) -> Result<u8, RpcError> {
    let (offset, len) = match a.range.as_deref() {
        Some(r) => kage_view::parse_range(r).ok_or_else(|| usage("range must be A:B"))?,
        None => (0, 0),
    };
    let mut stream = c
        .api
        .read_blob(BlobReq {
            exchange: a.id.clone(),
            part: a.part.clone().unwrap_or_default(),
            decoded: !a.encoded,
            offset,
            len,
            want_ref: a.local,
            session: c.session.clone(),
        })
        .await
        .map_err(rpc)?
        .into_inner();
    let mut sink: Box<dyn std::io::Write> = match &a.out {
        Some(p) => Box::new(
            std::fs::File::create(p)
                .map_err(|e| RpcError::new("io", format!("{}: {e}", p.display()), exit::RUNTIME))?,
        ),
        None => Box::new(std::io::stdout().lock()),
    };
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(rpc)?;
        if let Some(r) = chunk.r#ref {
            let data = crate::client_blob::read_local(&r)
                .map_err(|e| RpcError::new("io", e.to_string(), exit::RUNTIME))?;
            if !output::raw_bytes(&mut *sink, &data)? {
                break;
            }
        } else if !output::raw_bytes(&mut *sink, &chunk.data)? {
            break;
        }
    }
    Ok(exit::OK)
}

/// A line of `kage watch` itself; JSON like the events when `json`.
fn watch_note(json: bool, kind: &str, line: &str, data: Value) {
    if json {
        output::value(
            Fmt::Json,
            &json!({"seq": 0, "kind": kind, "line": line, "data": data}),
        );
    } else {
        output::text(line);
    }
}

async fn watch(
    fmt: Fmt,
    explicit_json: bool,
    data: &Path,
    key: String,
    w: WatchArgs,
) -> Result<u8, RpcError> {
    let json_notes = explicit_json && !w.lines;
    let mut since = w.since;
    let mut first = true;
    let remote = crate::client::remote().is_some();
    // A remote daemon is redialed with backoff; a local one is awaited through its lock.
    let mut backoff = Duration::from_millis(500);
    loop {
        let c = match connect(data, key.clone(), first).await {
            Ok(c) => c,
            Err(_) if !first => {
                if remote {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                } else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        let mut api = c.api.clone();
        let mut stream = match api
            .watch(WatchReq {
                session: c.session.clone(),
                since_seq: since,
                types: w.types.clone(),
                scope: w.scope.clone().unwrap_or_default(),
                exchanges: w.exchanges,
                rows: false,
            })
            .await
        {
            Ok(resp) => resp.into_inner(),
            Err(_) if !first => {
                if remote {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                } else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                continue;
            }
            Err(s) => return Err(rpc(s)),
        };
        backoff = Duration::from_millis(500);
        if first {
            watch_note(
                json_notes,
                "ready",
                &format!(
                    "KAGE-READY pid={} proxy={}",
                    c.hello.pid, c.hello.proxy_addr
                ),
                json!({"pid": c.hello.pid, "proxy": c.hello.proxy_addr}),
            );
            first = false;
        } else {
            watch_note(
                json_notes,
                "daemon-back",
                &format!("KAGE-EVENT daemon-back pid={} since={since}", c.hello.pid),
                json!({"pid": c.hello.pid, "since": since}),
            );
        }
        while let Some(ev) = stream.next().await {
            let Ok(ev) = ev else { break };
            if ev.seq > 0 {
                since = ev.seq;
            }
            if w.lines || fmt == Fmt::Text {
                output::text(&ev.line);
            } else {
                let data: Value = serde_json::from_str(&ev.json).unwrap_or(Value::Null);
                output::value(
                    Fmt::Json,
                    &json!({"seq": ev.seq, "kind": ev.kind, "line": ev.line, "data": data}),
                );
            }
        }
        watch_note(
            json_notes,
            "daemon-exit",
            &format!(
                "KAGE-EVENT daemon-exit since={since} (waiting for kaged; any other kage verb restarts it)"
            ),
            json!({"since": since}),
        );
        if remote {
            continue;
        }
        // Poll the registry; watch never spawns kaged itself.
        let paths = DaemonPaths::new(data);
        while !lock_held(&paths) {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

/// Lists every running `kaged` of this user (no project data directory needed).
pub(crate) fn daemon_ls(fmt: Fmt) -> Result<u8, RpcError> {
    let mut items = Vec::new();
    if let Some(dir) = user_index_dir()
        && let Ok(rd) = std::fs::read_dir(&dir)
    {
        for e in rd.filter_map(Result::ok) {
            let Ok(rec) = Record::read(&e.path()) else {
                continue;
            };
            let alive = lock_held(&DaemonPaths::new(&rec.data_dir));
            if !alive {
                let _ = std::fs::remove_file(e.path());
                continue;
            }
            items.push(json!({"pid": rec.pid, "data": rec.data_dir, "proxy": rec.proxy_addr, "mode": if rec.managed { "managed" } else { "user" }, "version": rec.version}));
        }
    }
    output::page(
        fmt,
        &json!({"items": items, "meta": {"total": items.len()}}),
        &[
            ("pid", "PID"),
            ("mode", "MODE"),
            ("proxy", "PROXY"),
            ("data", "DATA"),
        ],
    );
    Ok(exit::OK)
}

async fn daemon(fmt: Fmt, data: &Path, key: String, d: &DaemonCmd) -> Result<u8, RpcError> {
    match d {
        DaemonCmd::Ls => daemon_ls(fmt),
        DaemonCmd::Status => {
            let mut c = connect(data, key, false).await?;
            let st = c
                .api
                .status(kage_rpc::v1::Empty {})
                .await
                .map_err(rpc)?
                .into_inner();
            let v: Value = serde_json::from_str(&st.json).unwrap_or(Value::Null);
            output::value(fmt, &v);
            Ok(exit::OK)
        }
        DaemonCmd::Stop { force } => {
            let mut c = connect(data, key.clone(), false).await?;
            let others: Vec<String> = c
                .hello
                .active_work
                .iter()
                .filter(|w| !client::own_lease(w, &key))
                .cloned()
                .collect();
            if !force && !others.is_empty() {
                return Err(RpcError::new(
                    "busy",
                    format!("kaged has active work: {}", others.join("; ")),
                    exit::DAEMON,
                )
                .with_hint("finish or close these, or pass --force"));
            }
            let r = c
                .boot
                .shutdown(ShutdownReq {
                    force: true,
                    reason: "kage daemon stop".to_owned(),
                })
                .await
                .map_err(rpc)?
                .into_inner();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let paths = c.local_paths("kage daemon stop")?;
            while lock_held(paths) && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            output::value(fmt, &json!({"stopped": r.accepted, "pid": c.hello.pid}));
            Ok(exit::OK)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    fn show_args(args: &[&str]) -> ShowArgs {
        let mut full = vec!["kage", "show"];
        full.extend_from_slice(args);
        crate::Cli::try_parse_from(full)
            .map(|c| match c.cmd {
                Cmd::Show(a) => a,
                _ => panic!("expected Show"),
            })
            .expect("parse ShowArgs")
    }

    #[test]
    fn shape_rows_drops_noise_and_respects_fields() {
        let mut v = json!({
            "items": [
                {"id": "1-1", "m": "GET", "url": "http://a/", "s": 200, "len": 5, "proto": "HTTP/1.1", "ip": "1.2.3.4"}
            ],
            "meta": {"total": 1}
        });
        shape_rows(&mut v, None, DEFAULT_LS_DROP);
        assert!(v["items"][0].get("proto").is_none());
        assert!(v["items"][0].get("ip").is_none());
        assert_eq!(v["items"][0]["id"], "1-1");

        let mut v2 = json!({
            "items": [
                {"id": "1-1", "m": "GET", "proto": "HTTP/2", "ip": "1.2.3.4", "s": 200}
            ]
        });
        let keep = vec!["id".to_owned(), "proto".to_owned()];
        shape_rows(&mut v2, Some(&keep), DEFAULT_LS_DROP);
        assert_eq!(v2["items"][0], json!({"id": "1-1", "proto": "HTTP/2"}));
        assert_eq!(
            parse_fields(Some(vec![" ".to_owned()])).unwrap_err().code,
            "usage"
        );
    }

    #[test]
    fn show_out_validates_flags_and_picks_ranges() {
        assert_eq!(out_range_arg(&show_args(&["kage://out/1"])).unwrap(), None);
        assert_eq!(
            out_range_arg(&show_args(&["kage://out/1", "--raw"])).unwrap(),
            Some("0:".to_owned())
        );
        assert_eq!(
            out_range_arg(&show_args(&["kage://out/1", "--grep", "2999"])).unwrap(),
            Some("0:".to_owned())
        );
        assert_eq!(
            out_range_arg(&show_args(&["kage://out/1", "--max", "400"])).unwrap(),
            Some("0:400".to_owned())
        );
        for bad in [
            &["kage://out/1", "--part", "resp"][..],
            &["kage://out/1", "--headers", "all"][..],
            &["kage://out/1", "--original"][..],
            &["kage://out/1", "--reveal"][..],
            &["kage://out/1", "--raw", "--grep", "x"][..],
            &["kage://out/1", "--context", "1"][..],
            &["kage://out/1", "--max", "0"][..],
            &["kage://out/1", "--range", "0:10", "--max", "10"][..],
        ] {
            assert_eq!(
                out_range_arg(&show_args(bad)).unwrap_err().code,
                "usage",
                "{bad:?}"
            );
        }
    }

    #[test]
    fn search_and_ls_aliases_parse() {
        let cli = crate::Cli::try_parse_from([
            "kage", "search", "tok", "--host", "a.t", "--part", "resp", "-n", "5", "--fields",
            "id,snip",
        ])
        .expect("search aliases parse");
        match cli.cmd {
            Cmd::Search(a) => {
                assert_eq!(a.host.as_deref(), Some("a.t"));
                assert_eq!(a.side.as_deref(), Some("resp"));
                assert_eq!(a.limit, 5);
                assert_eq!(a.fields, Some(vec!["id".to_owned(), "snip".to_owned()]));
            }
            _ => panic!("expected Search"),
        }
        let cli = crate::Cli::try_parse_from(["kage", "ls", "-n", "7", "--fields", "id,m,url"])
            .expect("ls aliases parse");
        match cli.cmd {
            Cmd::Ls(a) => {
                assert_eq!(a.limit, 7);
                assert_eq!(
                    a.fields,
                    Some(vec!["id".to_owned(), "m".to_owned(), "url".to_owned()])
                );
            }
            _ => panic!("expected Ls"),
        }
    }
}

//! Registry-driven verbs: `kage <group> <sub> [ARGS] [--opt V]` calls `<group>.<sub>` with
//! positionals bound in parameter order and `--opt` values typed from the function's
//! descriptor (`kage account otp add alice --uri …` → `account.otp_add`). Help comes from the
//! same descriptors, so the CLI and `kage ref` never disagree.

use std::collections::{BTreeMap, HashSet};
use std::io::Read as _;
use std::path::Path;

use clap::builder::PossibleValuesParser;
use clap::{Arg, ArgAction, Command};
use kage_rpc::projects::{self, Projects};
use kage_rpc::{RpcError, exit};
use kage_script::FnDesc;
use serde_json::{Map, Value};

use crate::client::connect;
use crate::output::{self, Fmt};

/// Verb aliases that do not follow `<group>.<sub>`.
const ALIASES: &[(&str, &str)] = &[
    ("account.show", "account.get"),
    ("secret.show", "secret.get"),
    ("authz.run", "authz.matrix"),
    ("captcha.balance", "captcha.usage"),
    ("ws.replay", "http.ws"),
    ("ws.connect", "ws.open"),
];

fn usage(msg: impl Into<String>) -> RpcError {
    RpcError::new("usage", msg, exit::USAGE)
}

fn descs() -> &'static [FnDesc] {
    kage_daemon::functions()
}

fn find(name: &str) -> Option<&'static FnDesc> {
    let name = ALIASES
        .iter()
        .find(|(a, _)| *a == name)
        .map_or(name, |(_, f)| f);
    descs().iter().find(|d| d.name == name)
}

/// The registry groups that have verbs (`account`, `mail`, …).
pub(crate) fn groups() -> Vec<&'static str> {
    let mut g: Vec<&str> = descs()
        .iter()
        .filter_map(|d| d.name.split_once('.').map(|(g, _)| g))
        .collect();
    g.sort_unstable();
    g.dedup();
    g
}

fn group_help(group: &str) -> String {
    let mut s = format!(
        "kage {group} <verb> [ARGS] [--option VALUE]   (= kage call {group}.<verb> '{{…}}')\n\n"
    );
    let mut fs: Vec<&FnDesc> = descs()
        .iter()
        .filter(|d| d.name.starts_with(&format!("{group}.")))
        .collect();
    fs.sort_by(|a, b| a.name.cmp(&b.name));
    for d in fs {
        let verb = d.name[group.len() + 1..].replace('_', " ");
        s.push_str(&format!("  {verb:<16} {}\n", first_sentence(d)));
    }
    let aliases: Vec<&(&str, &str)> = ALIASES
        .iter()
        .filter(|(a, _)| a.split_once('.').is_some_and(|(g, _)| g == group))
        .collect();
    if !aliases.is_empty() {
        s.push_str("\nAliases:\n");
        for (alias, target) in aliases {
            let verb = alias[group.len() + 1..].replace('_', " ");
            let target = target.replace(['.', '_'], " ");
            s.push_str(&format!("  {verb:<16} = kage {target}\n"));
        }
    }
    if let Some(start) = job_start_of(group) {
        s.push_str(&format!("\nTo run one: {start}\n"));
    }
    s.push_str(&format!(
        "\nkage {group} <verb> --help for arguments; kage ref <words> to search all functions.\n"
    ));
    s
}

/// How to start the job a group is named after; the group itself only has its helpers.
fn job_start_of(group: &str) -> Option<&'static str> {
    Some(match group {
        "intruder" => "kage job start intruder --from ID --marker TEXT --payloads @list.txt",
        "scan" => "kage job start scan --from ID (or --host H)",
        "seq" => "kage job start sequencer --from ID --cookie NAME",
        _ => return None,
    })
}

/// The command for a word people try first, where a similarly spelled verb would mislead.
fn other_name(word: &str) -> Option<&'static str> {
    Some(match word {
        "replay" | "repeater" | "repeat" | "resend" | "request" => {
            "kage send ID replays a recorded request, kage send --url URL sends a new one"
        }
        "get" | "fetch" | "curl" => {
            "kage send --url URL sends a request, kage show ID prints a recorded one"
        }
        "view" | "cat" => "kage show ID",
        "list" | "requests" | "log" | "logs" | "traffic" | "flows" => "kage ls",
        "fuzz" | "brute" | "bruteforce" => return job_start_of("intruder"),
        "crawl" | "spider" => "kage job start crawl --url URL",
        "status" | "info" => "kage daemon status",
        "start" | "init" | "setup" => {
            "kaged starts on demand; eval \"$(kage env)\" puts this shell's traffic through it"
        }
        "stop" => "kage daemon stop",
        "version" => "kage --version",
        "encode" | "decode" | "decoder" => {
            "kage codec decode TEXT, kage codec bake TEXT '[\"base64_encode\"]'"
        }
        "report" | "findings" => "kage issue ls, kage issue report --format md --out FILE",
        "user" | "users" | "login" => "kage persona --help, kage account --help",
        _ => return None,
    })
}

/// `kage --help`'s footer: the registry groups (minus those a built-in command `shadowed`),
/// exit codes and CI.
pub(crate) fn after_help(shadowed: &[&str]) -> String {
    format!(
        "First time: `kage skill show` prints the guide; eval \"$(kage env)\" puts this shell's \
         traffic through Kage.\n\n\
         Registry verbs (kage <group> --help): send, diff, {}. \
         Exit codes: 0 ok, 1 runtime, 2 usage, 3 not found, 4 daemon, 5 pending (wait again), \
         6 script error, 7 budget, 8 cancelled, 9 vault sealed. \
         CI: kage plan run ci.yaml.",
        groups()
            .into_iter()
            .filter(|g| !shadowed.contains(g))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// The first sentence of a function's doc (as `kage <group> --help` lists it).
fn first_sentence(d: &FnDesc) -> &'static str {
    d.doc
        .split(". ")
        .next()
        .unwrap_or(d.doc)
        .trim_end_matches('.')
}

/// A node of the verb tree: the function its words name (if any) and longer verbs.
#[derive(Default)]
struct VerbNode {
    desc: Option<&'static FnDesc>,
    children: BTreeMap<&'static str, VerbNode>,
}

impl VerbNode {
    fn insert(&mut self, path: &[&'static str], d: &'static FnDesc) {
        match path.split_first() {
            None => self.desc = Some(d),
            Some((word, rest)) => self.children.entry(word).or_default().insert(rest, d),
        }
    }

    fn command(&self, word: &'static str, about: Option<String>, globals: &[String]) -> Command {
        let mut cmd = Command::new(word).disable_help_subcommand(true);
        if let Some(about) = about {
            cmd = cmd.about(about);
        }
        if let Some(d) = self.desc {
            cmd = cmd.about(first_sentence(d));
            let mut seen = HashSet::new();
            for &(k, ty, doc) in &d.options {
                let long = k.replace('_', "-");
                if globals.contains(&long) || long == "help" || !seen.insert(long.clone()) {
                    continue;
                }
                let mut arg = Arg::new(long.clone()).long(long).help(doc);
                arg = if ty == "bool" {
                    arg.action(ArgAction::SetTrue)
                } else {
                    arg.action(ArgAction::Append).value_name(ty.to_uppercase())
                };
                if let Some((_, values)) = d.enums.iter().find(|(name, _)| *name == k) {
                    arg = arg.value_parser(PossibleValuesParser::new(values.iter().copied()));
                }
                cmd = cmd.arg(arg);
            }
        }
        for (word, child) in &self.children {
            cmd = cmd.subcommand(child.command(word, None, globals));
        }
        cmd
    }
}

/// The registry verbs as clap commands, for shell completion: the groups (minus those a
/// built-in command `shadowed`), `send` and `diff`, nested the way [`resolve`] reads words,
/// with each function's options (minus the `globals` flags). Positionals are left out.
pub(crate) fn verb_commands(shadowed: &[String], globals: &[String]) -> Vec<Command> {
    let groups: Vec<&'static str> = groups()
        .into_iter()
        .filter(|g| !shadowed.iter().any(|s| s == g))
        .collect();
    let mut root = VerbNode::default();
    let mut add = |name: &'static str, d: &'static FnDesc| {
        let Some((group, rest)) = name.split_once('.') else {
            return;
        };
        if !groups.contains(&group) {
            return;
        }
        let mut path = vec![group];
        // `resolve` matches at most 3 words; the underscored form always resolves.
        if rest.split('_').count() <= 3 {
            path.extend(rest.split('_'));
        } else {
            path.push(rest);
        }
        root.insert(&path, d);
    };
    for d in descs() {
        add(d.name.as_str(), d);
    }
    for &(alias, target) in ALIASES {
        if let Some(d) = find(target) {
            add(alias, d);
        }
    }
    let mut out: Vec<Command> = root
        .children
        .iter()
        .map(|(group, node)| {
            node.command(
                group,
                Some(format!("Registry verbs: kage {group} --help")),
                globals,
            )
        })
        .collect();
    for (word, func) in [("send", "http.send"), ("diff", "diff")] {
        if let Some(d) = find(func) {
            let node = VerbNode {
                desc: Some(d),
                children: BTreeMap::new(),
            };
            out.push(node.command(word, None, globals));
        }
    }
    out
}

const VALUES_FOOTER: &str =
    "Values: @FILE|@-|@b64:FILE; arrays: a,b|[..]|@FILE|repeat; maps: k=v|{..}; bools: --no-NAME.";

fn cli_example(d: &FnDesc, verb: &str, kind: Option<&str>) -> Option<String> {
    if d.name == "http.send" && verb == "send" {
        return Some(
            "kage send ID --method POST --set-header 'Content-Type: application/json' --body '{\"a\":1}'"
                .to_owned(),
        );
    }
    if d.name == "job.start" {
        return Some(match kind {
            Some("intruder") => {
                "kage job start intruder --from ID --marker TEXT --payloads a,b".to_owned()
            }
            Some("ws_intruder") => {
                "kage job start ws_intruder --url wss://app.t/ws --message '{\"x\":\"§\"}' --marker § --payloads a,b"
                    .to_owned()
            }
            Some("scan") => "kage job start scan --host app.t --strength low".to_owned(),
            Some("crawl") => "kage job start crawl --url https://app.t/".to_owned(),
            Some("authz") => {
                "kage job start authz --host app.t --personas alice,bob".to_owned()
            }
            Some("authz_live") => {
                "kage job start authz_live --personas alice,bob --host app.t".to_owned()
            }
            Some("sequencer") => {
                "kage job start sequencer --from ID --cookie sid".to_owned()
            }
            Some("script") => "kage job start script --source 'print(\"hi\")'".to_owned(),
            _ => "kage job start intruder --help".to_owned(),
        });
    }
    // What the required arguments alone do not show.
    if let Some(ex) = match d.name.as_str() {
        "authz.matrix" => Some("kage authz matrix --from ID --personas bob"),
        "persona.set" => Some("kage persona set bob --headers 'Cookie: sid=…'"),
        "issue.add" => {
            Some("kage issue add 'IDOR on orders' --severity high --exchange ID --cwe 639")
        }
        "issue.report" => Some("kage issue report --format md --out report.md"),
        "job.rows" => Some("kage job rows N --sort anomaly --limit 20"),
        _ => None,
    } {
        return Some(ex.to_owned());
    }
    let mut parts = vec![format!("kage {verb}")];
    for p in d.params.iter().filter(|p| !p.flatten && p.required) {
        parts.push(format!("<{}>", p.name));
    }
    Some(parts.join(" "))
}

/// The options of `job.start` that `kind` takes: what its line of the doc (`- KIND: … (a, b|c; …)`)
/// and the `Common options:` line name. `None` without such a line.
fn kind_options(doc: &'static str, kind: &str) -> Option<HashSet<&'static str>> {
    let own = doc.lines().find_map(|l| {
        let (_, list) = l
            .strip_prefix("- ")?
            .strip_prefix(kind)?
            .strip_prefix(':')?
            .split_once('(')?;
        Some(list)
    })?;
    let common = doc
        .lines()
        .find_map(|l| l.strip_prefix("Common options:"))
        .unwrap_or_default();
    Some(
        [own, common]
            .into_iter()
            .flat_map(|list| list.split(|c: char| !c.is_ascii_alphanumeric() && c != '_'))
            .filter(|w| !w.is_empty())
            .collect(),
    )
}

fn fn_help(d: &FnDesc, verb: &str) -> String {
    fn_help_for(d, verb, None)
}

fn fn_help_for(d: &FnDesc, verb: &str, kind: Option<&str>) -> String {
    let mut s = format!("kage {verb}");
    // `kage send [ID]`: the positional is the exchange (--from), not http.send's `req`.
    let send = verb == "send";
    if send {
        s.push_str(" [ID]");
    } else if let Some(k) = kind {
        s.push_str(&format!(" {k}"));
    } else {
        for p in d.params.iter().filter(|p| !p.flatten) {
            s.push_str(&if p.required {
                format!(" <{}>", p.name)
            } else {
                format!(" [{}]", p.name)
            });
        }
    }
    if let Some(k) = kind {
        s.push_str(&format!("\n\n{} (kind: {k}).\n", first_sentence(d)));
    } else {
        s.push_str(&format!("\n\n{}\n", d.doc));
    }
    let pos: Vec<_> = d.params.iter().filter(|p| !p.flatten && !send).collect();
    if send {
        s.push_str("\nArguments:\n  ID = --from (an exchange id or handle)\n");
    } else if kind.is_none() && !pos.is_empty() {
        s.push_str("\nArguments:\n");
        for p in pos {
            s.push_str(&format!("  {:<18} {} {}\n", p.name, p.ty, p.doc));
        }
    }
    let of_kind = kind.and_then(|k| kind_options(d.doc, k));
    if !d.options.is_empty() {
        s.push_str("\nOptions:\n");
        for (k, ty, doc) in &d.options {
            if of_kind.as_ref().is_some_and(|names| !names.contains(k)) {
                continue;
            }
            s.push_str(&format!("  --{:<16} {ty} {doc}\n", k.replace('_', "-")));
        }
    }
    s.push_str(&format!("\n{VALUES_FOOTER}\n"));
    if let Some(ex) = cli_example(d, verb, kind) {
        s.push_str(&format!("Example (CLI): {ex}\n"));
    }
    if !d.example.is_empty() && kind.is_none_or(|k| d.example.contains(&format!("\"{k}\""))) {
        s.push_str(&format!("Example (Rhai): {}\n", d.example));
    }
    s
}

/// First positional word in `args` (before `--`, skipping option values) when `d` is `job.start`
/// and it names a valid kind.
fn help_job_kind<'a>(d: &FnDesc, args: &'a [String]) -> Option<&'a str> {
    if d.name != "job.start" {
        return None;
    }
    let kinds = d
        .enums
        .iter()
        .find(|(name, _)| *name == "kind")
        .map(|(_, vs)| *vs)?;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if w == "--" {
            break;
        }
        if let Some(v) = w.strip_prefix("--kind=") {
            return kinds.contains(&v).then_some(v);
        }
        if w == "--kind" {
            return args
                .get(i + 1)
                .and_then(|v| kinds.contains(&v.as_str()).then_some(v.as_str()));
        }
        if let Some(flag) = w.strip_prefix("--").filter(|f| !f.is_empty()) {
            let (takes_val, takes_bool) = option_takes_value(d, flag);
            let bool_val = takes_bool && args.get(i + 1).is_some_and(|n| is_bool_word(n));
            i += if takes_val || bool_val { 2 } else { 1 };
            continue;
        }
        if !w.starts_with('-') {
            return kinds.contains(&w.as_str()).then_some(w.as_str());
        }
        i += 1;
    }
    None
}

/// Whether a trailing `--data VALUE` looks like a curl-style request body instead of a project
/// directory. Refused only on `send`, `http send` and `job start intruder`, and only when VALUE is
/// neither an existing directory nor a project (`@gui`, `@NAME`).
fn refuses_trailing_data(d: &FnDesc, args: &[String], data: Option<&Path>) -> bool {
    if data.is_some_and(|p| p.is_dir() || names_project(p, Projects::of_user().as_ref())) {
        return false;
    }
    match d.name.as_str() {
        "http.send" => true,
        "job.start" => help_job_kind(d, args) == Some("intruder"),
        _ => false,
    }
}

/// Whether `data` is `@gui` or the `@NAME` of a listed project (not curl's `--data @FILE`).
fn names_project(data: &Path, projects: Option<&Projects>) -> bool {
    data.to_str()
        .and_then(|s| s.strip_prefix('@'))
        .is_some_and(|name| {
            name == projects::FRONT
                || projects.is_some_and(|l| {
                    l.find(name)
                        .map_or_else(|e| e.code == "ambiguous", |_| true)
                })
        })
}

fn data_flag_for_body_fn(verb: &str) -> RpcError {
    usage("--data names the project directory").with_hint(format!(
        "the request body is --body; put --data DIR before `{verb}` (e.g. `kage --data DIR {verb}`) to pick a project"
    ))
}

/// Refuses short-flag tokens like `-H`, `-d`, `-X` before `--` (negative numbers and bare `-`
/// stay positional values).
fn unknown_short_flag(d: &FnDesc, w: &str) -> Option<RpcError> {
    let rest = w.strip_prefix('-')?;
    let first = rest.chars().next()?;
    if first == '-' || !first.is_ascii_alphabetic() {
        return None;
    }
    let hint = match first {
        'H' if d.declares("set_header") => "did you mean --set-header?".to_owned(),
        'H' if d.declares("headers") => "did you mean --headers?".to_owned(),
        'd' if d.declares("body") => "did you mean --body?".to_owned(),
        'X' if d.declares("method") => "did you mean --method?".to_owned(),
        _ => format!(
            "use --long flags (kage {} --help), or put -- before a value starting with '-'",
            d.name.replace('.', " ")
        ),
    };
    let flag = if rest.len() == 1 {
        w
    } else if matches!(first, 'H' | 'd' | 'X') {
        &w[..2]
    } else {
        w
    };
    Some(usage(format!("unknown short flag {flag}")).with_hint(hint))
}

fn option_alias_hint(d: &FnDesc, name: &str) -> Option<String> {
    match name {
        "header" | "headers" if d.declares("set_header") => {
            Some("did you mean --set-header?".to_owned())
        }
        "header" if d.declares("headers") => Some("did you mean --headers?".to_owned()),
        "body" if d.declares("data") && !d.declares("body") => {
            Some("did you mean --data?".to_owned())
        }
        "cookie" | "cookies" if d.declares("set_header") => {
            Some("--set-header 'Cookie: …', or --persona NAME".to_owned())
        }
        "wordlist" if d.declares("payloads") => {
            Some("--payloads @FILE, or --sets wordlist:NAME (kage intruder wordlists)".to_owned())
        }
        "description" if d.declares("detail") => Some("did you mean --detail?".to_owned()),
        "username" if d.declares("user") => Some("did you mean --user?".to_owned()),
        _ => None,
    }
}

fn read_at(v: &str) -> Result<String, RpcError> {
    let Some(path) = v.strip_prefix('@') else {
        return Ok(v.to_owned());
    };
    if path == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| RpcError::new("io", format!("read stdin: {e}"), exit::RUNTIME))?;
        return Ok(s);
    }
    std::fs::read_to_string(path).map_err(|e| usage(format!("read {path}: {e}")))
}

/// `@b64:PATH` (`@b64:-` stdin): the bytes as base64 text.
fn read_b64(path: &str) -> Result<String, RpcError> {
    use base64::Engine as _;
    let bytes = if path == "-" {
        let mut b = Vec::new();
        std::io::stdin()
            .read_to_end(&mut b)
            .map_err(|e| RpcError::new("io", format!("read stdin: {e}"), exit::RUNTIME))?;
        b
    } else {
        std::fs::read(path).map_err(|e| usage(format!("read {path}: {e}")))?
    };
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// A plain comma list (`a,b`, handles, hosts): split on commas. Anything else (JSON, a regex
/// like `a{1,5}`, a header line) is one item.
fn is_word_list(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || "_.:/@%#~=-,".contains(c))
}

/// A word `--flag` of a bool option takes as its value.
fn is_bool_word(w: &str) -> bool {
    matches!(
        w,
        "true" | "false" | "0" | "1" | "yes" | "no" | "on" | "off"
    )
}

/// An intruder payload set spec (`list:a,b`, `num:1..9`): one item, commas included.
fn is_set_spec(text: &str) -> bool {
    text.split_once(':').is_some_and(|(k, _)| {
        matches!(
            k,
            "num" | "date" | "null" | "chars" | "list" | "file" | "url" | "xss" | "wordlist"
        )
    })
}

/// Types a CLI string by the parameter type.
fn coerce(name: &str, ty: &str, raw: &str) -> Result<Value, RpcError> {
    coerce_with(name, ty, raw, crate::client::remote().is_some())
}

fn coerce_with(name: &str, ty: &str, raw: &str, is_remote: bool) -> Result<Value, RpcError> {
    let ty = ty.to_ascii_lowercase();
    if let Some(path) = raw.strip_prefix("@b64:") {
        if !matches!(ty.as_str(), "string" | "file_or_text") {
            return Err(usage(format!("@b64: gives base64 text; {name} takes {ty}")));
        }
        return Ok(Value::String(read_b64(path)?));
    }
    Ok(match ty.as_str() {
        "int" | "i64" | "integer" => Value::from(
            raw.parse::<i64>()
                .map_err(|_| usage(format!("--{name} wants an integer, got {raw:?}")))?,
        ),
        "float" | "f64" | "number" => Value::from(
            raw.parse::<f64>()
                .map_err(|_| usage(format!("--{name} wants a number, got {raw:?}")))?,
        ),
        "bool" => match raw {
            "" | "1" | "true" | "yes" | "on" => Value::Bool(true),
            "0" | "false" | "no" | "off" => Value::Bool(false),
            _ => return Err(usage(format!("--{name} wants true or false, got {raw:?}"))),
        },
        // A remote kaged reads its own files: the path goes as written.
        "path" if is_remote => Value::String(raw.to_owned()),
        // A local file goes to a remote kaged as its contents (binary images as base64).
        "file_or_text" if is_remote => {
            let p = std::path::Path::new(raw);
            if p.is_file() {
                if matches!(name, "qr" | "image") {
                    use base64::Engine as _;
                    let bytes = std::fs::read(p).map_err(|e| usage(format!("read {raw}: {e}")))?;
                    Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
                } else {
                    Value::String(
                        std::fs::read_to_string(p)
                            .map_err(|e| usage(format!("read {raw}: {e}")))?,
                    )
                }
            } else {
                Value::String(raw.to_owned())
            }
        }
        // Paths are read by kaged, whose working directory is not ours: make them absolute.
        "path" => {
            let p = std::path::Path::new(raw);
            let abs = if p.is_absolute() {
                p.to_path_buf()
            } else {
                std::env::current_dir()
                    .map_err(|e| usage(e.to_string()))?
                    .join(p)
            };
            Value::String(abs.display().to_string())
        }
        // A file name (made absolute when it exists here) or the value itself.
        "file_or_text" => {
            let p = std::path::Path::new(raw);
            match std::fs::canonicalize(p) {
                Ok(abs) if p.is_file() => Value::String(abs.display().to_string()),
                _ => Value::String(raw.to_owned()),
            }
        }
        "array" => {
            let text = read_at(raw)?;
            if text.trim_start().starts_with('[')
                && let Ok(v @ Value::Array(_)) = serde_json::from_str::<Value>(&text)
            {
                v
            } else if raw.starts_with('@') {
                Value::from(
                    text.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>(),
                )
            } else if matches!(name, "set_header" | "headers")
                || (name == "sets" && is_set_spec(&text))
            {
                // Header lines may hold commas (`Accept-Encoding: gzip, br`); payload set
                // specs too (`list:a,b`): one item per flag.
                Value::from(vec![text])
            } else if is_word_list(&text) {
                Value::from(
                    text.split(',')
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>(),
                )
            } else {
                // A header line, cookie string, regex or JSON value is one item; repeat the
                // flag for more.
                Value::from(vec![text])
            }
        }
        "map" => {
            let text = read_at(raw)?;
            let bad = || usage(format!("--{name} wants a JSON object or k=v pairs"));
            if text.trim_start().starts_with('{') {
                match serde_json::from_str::<Value>(&text) {
                    Ok(v @ Value::Object(_)) => v,
                    _ => return Err(bad()),
                }
            } else {
                let mut m = Map::new();
                for pair in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    let (k, v) = pair.split_once('=').ok_or_else(bad)?;
                    m.insert(k.trim().to_owned(), Value::String(v.trim().to_owned()));
                }
                Value::Object(m)
            }
        }
        _ => {
            let text = read_at(raw)?;
            let t = text.trim_start();
            if ty != "string" && (t.starts_with('{') || t.starts_with('[')) {
                serde_json::from_str(t).map_err(|e| usage(format!("--{name}: {e}")))?
            } else {
                Value::String(text)
            }
        }
    })
}

/// For a `--FLAG` (after stripping `--`), returns `(takes_value, takes_bool_word)`:
/// whether the option always consumes the next token, or consumes it when it is a bool word.
fn option_takes_value(d: &FnDesc, raw_flag: &str) -> (bool, bool) {
    if raw_flag.contains('=') {
        return (false, false);
    }
    let name = raw_flag.replace('-', "_");
    if let Some(base) = name.strip_prefix("no_")
        && d.type_of(base) == Some("bool")
    {
        return (false, false);
    }
    match d.type_of(&name) {
        Some("bool") => (false, true),
        Some(_) => (true, false),
        None => (false, false),
    }
}

/// Whether `args` asks for help (`-h` or `--help`) as a flag token before `--` and outside
/// option values.
fn wants_help(d: &FnDesc, args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        if w == "--" {
            return false;
        }
        if w == "--help" || w == "-h" {
            return true;
        }
        if let Some(flag) = w.strip_prefix("--").filter(|f| !f.is_empty()) {
            let (takes_val, takes_bool) = option_takes_value(d, flag);
            if takes_val || (takes_bool && args.get(i + 1).is_some_and(|n| is_bool_word(n))) {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Binds CLI words (after the verb) to a call's argument object.
fn bind(d: &FnDesc, verb: &str, words: &[String]) -> Result<Value, RpcError> {
    let ty_of = |k: &str| -> Option<&'static str> {
        d.params
            .iter()
            .filter(|p| !p.flatten)
            .find(|p| p.name == k)
            .map(|p| p.ty)
            .or_else(|| {
                d.options
                    .iter()
                    .find(|(o, _, _)| *o == k)
                    .map(|(_, t, _)| *t)
            })
    };
    let mut out = Map::new();
    let mut positional = d.params.iter().filter(|p| !p.flatten);
    let mut end_of_opts = false;
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if !end_of_opts && w == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if !end_of_opts && let Some(err) = unknown_short_flag(d, w) {
            return Err(err);
        }
        if !end_of_opts && let Some(flag) = w.strip_prefix("--").filter(|f| !f.is_empty()) {
            let (name, inline) = match flag.split_once('=') {
                Some((n, v)) => (n.replace('-', "_"), Some(v.to_owned())),
                None => (flag.replace('-', "_"), None),
            };
            if name == "data" {
                let val = inline
                    .as_deref()
                    .or_else(|| words.get(i + 1).map(String::as_str))
                    .map(Path::new);
                if refuses_trailing_data(d, words, val) {
                    return Err(data_flag_for_body_fn(verb));
                }
            }
            let (name, negated) = match name.strip_prefix("no_") {
                Some(n) if ty_of(n) == Some("bool") => (n.to_owned(), true),
                _ => (name, false),
            };
            let Some(ty) = ty_of(&name) else {
                let known: Vec<String> = d
                    .options
                    .iter()
                    .map(|(k, _, _)| k.replace('_', "-"))
                    .collect();
                let dashed = name.replace('_', "-");
                let hint =
                    kage_script::registry::suggest(&dashed, known.iter().map(String::as_str))
                        .map(|s| format!("did you mean --{s}?"))
                        .or_else(|| option_alias_hint(d, &name))
                        .unwrap_or_else(|| format!("kage {verb} --help"));
                return Err(usage(format!("{} has no option --{dashed}", d.name)).with_hint(hint));
            };
            let raw = if negated {
                "false".to_owned()
            } else if let Some(v) = inline {
                v
            } else if ty == "bool" && words.get(i + 1).is_none_or(|n| !is_bool_word(n)) {
                String::new()
            } else {
                i += 1;
                words
                    .get(i)
                    .cloned()
                    .ok_or_else(|| usage(format!("--{} needs a value", name.replace('_', "-"))))?
            };
            let v = coerce(&name, ty, &raw)?;
            // A repeated array option accumulates.
            match (out.get_mut(&name), ty) {
                (Some(Value::Array(a)), "array") => {
                    a.extend(v.as_array().cloned().unwrap_or_default())
                }
                _ => {
                    out.insert(name, v);
                }
            }
        } else {
            let p = positional
                .by_ref()
                .find(|p| !out.contains_key(p.name))
                .ok_or_else(|| {
                    usage(format!("{} takes no more arguments (got {w:?})", d.name)).with_hint(
                        if d.declares("from") {
                            "an exchange goes to --from ID".to_owned()
                        } else {
                            format!("kage {verb} --help")
                        },
                    )
                })?;
            out.insert(p.name.to_owned(), coerce(p.name, p.ty, w)?);
        }
        i += 1;
    }
    if let Some(p) = d
        .params
        .iter()
        .find(|p| p.required && !p.flatten && !out.contains_key(p.name))
    {
        return Err(usage(format!("missing <{}> ({})", p.name, p.doc))
            .with_hint(format!("kage {} --help", d.name.replace('.', " "))));
    }
    Ok(Value::Object(out))
}

/// Prints a call result: pages as rows, `{pending: true}` as exit 5.
pub(crate) fn print(fmt: Fmt, v: &Value) -> u8 {
    if let Some(items) = v.get("items").and_then(Value::as_array) {
        let mut cols: Vec<String> = Vec::new();
        for it in items.iter().take(20) {
            if let Some(o) = it.as_object() {
                for (k, val) in o {
                    if cols.len() < 7
                        && !cols.contains(k)
                        && !val.is_object()
                        && !(val.is_array() && val.to_string().len() > 60)
                    {
                        cols.push(k.clone());
                    }
                }
            }
        }
        let heads: Vec<String> = cols.iter().map(|c| c.to_ascii_uppercase()).collect();
        let pairs: Vec<(&str, &str)> = cols
            .iter()
            .map(String::as_str)
            .zip(heads.iter().map(String::as_str))
            .collect();
        output::page(fmt, v, &pairs);
    } else if fmt == Fmt::Text
        && let Some(t) = v.get("text").and_then(Value::as_str)
        && v.as_object().is_some_and(|o| o.len() <= 2)
    {
        output::text(t);
    } else {
        output::value(fmt, v);
    }
    if v.get("pending").and_then(Value::as_bool) == Some(true) {
        exit::PENDING
    } else {
        exit::OK
    }
}

/// Resolves `words` (`[group, sub…, args…]`) to a function and its bound arguments; `Ok(None)`
/// means help was printed.
#[cfg(test)]
pub(crate) fn resolve(words: &[String]) -> Result<Option<(&'static FnDesc, Value)>, RpcError> {
    resolve_with(words, &[])
}

fn resolve_with(
    words: &[String],
    builtins: &[&str],
) -> Result<Option<(&'static FnDesc, Value)>, RpcError> {
    let Some(group) = words.first().map(String::as_str) else {
        return Err(usage("missing verb").with_hint("kage --help"));
    };
    // Top-level verbs: `kage send [ID] …` = http.send (positional = --from), `kage diff A B`.
    if let Some(func) = match group {
        "send" => Some("http.send"),
        "diff" => Some("diff"),
        _ => None,
    } {
        let d = find(func).ok_or_else(|| usage(format!("{func} is not registered")))?;
        let rest = &words[1..];
        if wants_help(d, rest) {
            output::text(&fn_help(d, group));
            return Ok(None);
        }
        if func == "http.send" {
            let mut rest = rest.to_vec();
            // The first word that is neither an option nor an option's value is the exchange.
            let mut i = 0;
            while i < rest.len() {
                let w = &rest[i];
                if w == "--" {
                    if i + 1 < rest.len() {
                        let id = rest.remove(i + 1);
                        rest.splice(0..0, ["--from".to_owned(), id]);
                    }
                    break;
                }
                if let Some(err) = unknown_short_flag(d, w) {
                    return Err(err);
                }
                if let Some(flag) = w.strip_prefix("--").filter(|f| !f.is_empty()) {
                    let (takes_val, takes_bool) = option_takes_value(d, flag);
                    let bool_value = takes_bool && rest.get(i + 1).is_some_and(|n| is_bool_word(n));
                    i += if takes_val || bool_value { 2 } else { 1 };
                    continue;
                }
                let id = rest.remove(i);
                // `send URL` and `send GET URL`, as curl and httpie take them.
                if let Some(url) = [Some(&id), rest.get(i)]
                    .into_iter()
                    .flatten()
                    .find(|w| w.starts_with("http://") || w.starts_with("https://"))
                {
                    return Err(usage("kage send takes an exchange id; a URL goes to --url")
                        .with_hint(format!("kage send --url {url} [--method POST]")));
                }
                rest.splice(0..0, ["--from".to_owned(), id]);
                break;
            }
            return Ok(Some((d, bind(d, group, &rest)?)));
        }
        return Ok(Some((d, bind(d, group, rest)?)));
    }
    if !groups().contains(&group) {
        let gs = groups();
        let candidates = gs
            .iter()
            .copied()
            .chain(builtins.iter().copied())
            .chain(["send", "diff"]);
        let hint = other_name(group)
            .map(str::to_owned)
            .or_else(|| {
                kage_script::registry::suggest(group, candidates)
                    .map(|s| format!("did you mean `kage {s}`?"))
            })
            .unwrap_or_else(|| "kage --help".to_owned());
        return Err(usage(format!("unknown verb {group:?}")).with_hint(hint));
    }
    let rest = &words[1..];
    if rest.is_empty() || matches!(rest[0].as_str(), "--help" | "-h" | "help") {
        output::text(&group_help(group));
        return Ok(None);
    }
    // Longest match: `otp add` → `.otp_add` before `.otp`.
    let subs: Vec<&String> = rest
        .iter()
        .take_while(|w| !w.starts_with('-'))
        .take(3)
        .collect();
    for n in (1..=subs.len()).rev() {
        let name = format!(
            "{group}.{}",
            subs[..n]
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("_")
        );
        if let Some(d) = find(&name) {
            let args = &rest[n..];
            let verb = format!(
                "{group} {}",
                subs[..n]
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            if wants_help(d, args) {
                output::text(&fn_help_for(d, &verb, help_job_kind(d, args)));
                return Ok(None);
            }
            return Ok(Some((d, bind(d, &verb, args)?)));
        }
    }
    let verbs: Vec<String> = descs()
        .iter()
        .filter_map(|d| {
            d.name
                .strip_prefix(&format!("{group}."))
                .map(|v| v.replace('_', " "))
        })
        .collect();
    let hint = kage_script::registry::suggest(&rest[0], verbs.iter().map(String::as_str))
        .map(|s| format!("did you mean `kage {group} {s}`?"))
        .or_else(|| job_start_of(group).map(str::to_owned))
        .unwrap_or_else(|| format!("kage {group} --help"));
    Err(usage(format!("unknown verb `{group} {}`", rest[0])).with_hint(hint))
}

/// The function `words` name (as [`resolve`] finds it), the number of verb words, and the verb
/// text shown in errors, without binding or printing.
fn lookup_verb(words: &[String]) -> Option<(&'static FnDesc, usize, String)> {
    let group = words.first()?.as_str();
    match group {
        "send" => return find("http.send").map(|d| (d, 1, "send".to_owned())),
        "diff" => return find("diff").map(|d| (d, 1, "diff".to_owned())),
        _ => {}
    }
    let subs: Vec<&str> = words[1..]
        .iter()
        .take_while(|w| !w.starts_with('-'))
        .take(3)
        .map(String::as_str)
        .collect();
    (1..=subs.len()).rev().find_map(|n| {
        find(&format!("{group}.{}", subs[..n].join("_")))
            .map(|d| (d, 1 + n, format!("{group} {}", subs[..n].join(" "))))
    })
}

/// Global flags written after an external verb (`kage account ls --json`).
#[derive(Default)]
pub(crate) struct Globals {
    pub(crate) json: bool,
    pub(crate) text: bool,
    pub(crate) data: Option<std::path::PathBuf>,
    pub(crate) session: Option<String>,
    pub(crate) idempotency_key: Option<String>,
    pub(crate) remote: Option<String>,
    pub(crate) token_file: Option<std::path::PathBuf>,
    pub(crate) project: Option<String>,
}

/// Where a trailing global flag's value goes.
enum Slot<'a> {
    Path(&'a mut Option<std::path::PathBuf>),
    Text(&'a mut Option<String>),
}

/// Splits global flags out of an external verb's words.
#[cfg(test)]
pub(crate) fn globals(words: Vec<String>) -> Result<(Vec<String>, Globals), RpcError> {
    let mut g = Globals::default();
    let out = globals_into(words, &mut g)?;
    Ok((out, g))
}

/// Splits global flags out of an external verb's words into `g`, so flags parsed before an error
/// (notably `--json` and `--text`) remain visible to the caller.
pub(crate) fn globals_into(words: Vec<String>, g: &mut Globals) -> Result<Vec<String>, RpcError> {
    // A function with its own option (e.g. `kage codec decode --data X`, `kage send --body --json`)
    // keeps those flags and their values; `--` ends option scanning so everything after stays verbatim.
    let (desc, verb_len, verb) = match lookup_verb(&words) {
        Some((d, len, v)) => (Some(d), len, v),
        None => (None, 0, String::new()),
    };
    let is_share = words.len() >= 2 && words[0] == "account" && words[1] == "share";
    let mut out = Vec::with_capacity(words.len());
    let mut it = words.into_iter().peekable();
    while let Some(w) = it.next() {
        if w == "--" {
            out.push(w);
            out.extend(it);
            break;
        }
        if let Some(flag) = w.strip_prefix("--").filter(|f| !f.is_empty()) {
            let (raw_name, inline) = match flag.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (flag, None),
            };
            let norm = raw_name.replace('-', "_");
            if let Some(d) = desc {
                let (takes_val, takes_bool) = option_takes_value(d, flag);
                let declared = takes_val
                    || takes_bool
                    || d.declares(&norm)
                    || norm
                        .strip_prefix("no_")
                        .is_some_and(|base| d.type_of(base) == Some("bool"));
                if declared {
                    out.push(w);
                    if (takes_val || (takes_bool && it.peek().is_some_and(|v| is_bool_word(v))))
                        && let Some(v) = it.next()
                    {
                        out.push(v);
                    }
                    continue;
                }
            }
            if is_share && matches!(raw_name, "to" | "passphrase") {
                let takes_next = inline.is_none();
                out.push(w);
                if takes_next && let Some(v) = it.next() {
                    out.push(v);
                }
                continue;
            }
        }
        match w.as_str() {
            "--json" => g.json = true,
            "--text" => g.text = true,
            _ => {
                let Some(flag) = w.strip_prefix("--") else {
                    out.push(w);
                    continue;
                };
                let (name, inline) = match flag.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_owned())),
                    None => (flag, None),
                };
                let slot = match name {
                    "data" => Slot::Path(&mut g.data),
                    "session" => Slot::Text(&mut g.session),
                    "idempotency-key" => Slot::Text(&mut g.idempotency_key),
                    "remote" => Slot::Text(&mut g.remote),
                    "token-file" => Slot::Path(&mut g.token_file),
                    "project" => Slot::Text(&mut g.project),
                    _ => {
                        out.push(w);
                        continue;
                    }
                };
                let v = match inline {
                    Some(v) => v,
                    None => it
                        .next()
                        .ok_or_else(|| usage(format!("--{name} needs a value")))?,
                };
                match slot {
                    Slot::Path(p) => *p = Some(v.into()),
                    Slot::Text(t) => *t = Some(v),
                }
            }
        }
    }
    if let (Some(d), Some(data)) = (desc, g.data.as_deref())
        && refuses_trailing_data(d, out.get(verb_len..).unwrap_or(&[]), Some(data))
    {
        return Err(data_flag_for_body_fn(&verb));
    }
    Ok(out)
}

/// `kage account share NAME --to LINK [--include-secrets --passphrase P]`: a one-account pack
/// from this project imported into the linked one (never a shared store).
async fn share(
    fmt: Fmt,
    data_flag: Option<&Path>,
    key: String,
    words: &[String],
) -> Result<u8, RpcError> {
    let mut name = None;
    let (mut to, mut secrets, mut pass) = (None, false, None);
    let mut end_of_opts = false;
    let mut it = words.iter();
    while let Some(w) = it.next() {
        if end_of_opts {
            if name.is_none() {
                name = Some(w.to_owned());
                continue;
            }
            return Err(usage(format!("unexpected {w:?}")));
        }
        match w.as_str() {
            "--" => end_of_opts = true,
            "--to" => {
                to = Some(
                    it.next()
                        .ok_or_else(|| usage("--to needs a value"))?
                        .clone(),
                );
            }
            "--include-secrets" => secrets = true,
            "--passphrase" => {
                pass = Some(
                    read_at(
                        it.next()
                            .ok_or_else(|| usage("--passphrase needs a value"))?,
                    )?
                    .trim_end_matches('\n')
                    .to_owned(),
                )
            }
            "--help" | "-h" => {
                output::text(
                    "kage account share NAME --to LINK [--include-secrets --passphrase P|@file|@-]\n\nCopies one account into a linked project (kage link add) as a one-off pack.\n",
                );
                return Ok(exit::OK);
            }
            other => {
                if let Some(v) = other.strip_prefix("--to=") {
                    to = Some(v.to_owned());
                } else if let Some(v) = other.strip_prefix("--passphrase=") {
                    pass = Some(read_at(v)?.trim_end_matches('\n').to_owned());
                } else if name.is_none() && !other.starts_with("--") {
                    name = Some(other.to_owned());
                } else {
                    return Err(usage(format!("unexpected {other:?}")));
                }
            }
        }
    }
    let name = name.ok_or_else(|| usage("kage account share NAME --to LINK"))?;
    let to = to.ok_or_else(|| usage("--to LINK (kage link ls)"))?;
    let data = crate::data_dir(data_flag)?;
    let target = crate::links::resolve(&data, &to)?;
    let mut c = connect(&data, key.clone(), true).await?;
    // Inline: each daemon only touches files inside its own project.
    let mut args =
        serde_json::json!({"inline": true, "accounts": [name], "include_secrets": secrets});
    if let Some(p) = &pass {
        args["passphrase"] = Value::String(p.clone());
    }
    let packed = c.call("pack.export", args).await?;
    let pack = packed["data"].as_str().unwrap_or_default().to_owned();
    let mut other = connect(&target, key, true).await?;
    let mut args = serde_json::json!({"data": pack});
    if let Some(p) = &pass {
        args["passphrase"] = Value::String(p.clone());
    }
    let v = other.call("pack.import", args).await?;
    Ok(print(
        fmt,
        &serde_json::json!({"shared": name, "to": to, "result": v}),
    ))
}

/// Runs `kage <group> <verb> …`.
pub(crate) async fn run(
    fmt: Fmt,
    data_flag: Option<&Path>,
    key: String,
    words: Vec<String>,
    builtins: &[&str],
) -> Result<u8, RpcError> {
    if words.len() >= 2 && words[0] == "account" && words[1] == "share" {
        return share(fmt, data_flag, key, &words[2..]).await;
    }
    let Some((d, args)) = resolve_with(&words, builtins)? else {
        return Ok(exit::OK);
    };
    let data = crate::data_dir(data_flag)?;
    let mut c = connect(&data, key, true).await?;
    let v = c.call(&d.name, args).await?;
    Ok(print(fmt, &v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn globals_leave_a_function_its_own_flags() {
        let (out, g) = globals(w("codec decode --data abc")).unwrap();
        assert_eq!(out, w("codec decode --data abc"));
        assert!(g.data.is_none());
        let (out, g) = globals(w("account ls --data /x")).unwrap();
        assert_eq!(out, w("account ls"));
        assert_eq!(g.data.as_deref(), Some(Path::new("/x")));
        let (out, g) = globals(w("audit ls --session=all --json")).unwrap();
        assert_eq!(out, w("audit ls --session=all"));
        assert!(g.json && g.session.is_none());
    }

    #[test]
    fn errors_name_the_command_that_was_meant() {
        for (words, hint) in [
            ("send http://a.t/x", "kage send --url http://a.t/x"),
            ("send GET https://a.t/x", "kage send --url https://a.t/x"),
            ("replay X1", "kage send ID"),
            ("stop", "kage daemon stop"),
            ("scan run", "kage job start scan"),
            ("intruder start", "kage job start intruder"),
            ("persona set p --name q", "kage persona set --help"),
            ("send X1 --cookie a=b", "--set-header"),
            ("job start intruder X1", "--from"),
        ] {
            let e = resolve(&w(words)).unwrap_err();
            assert!(e.hint.contains(hint), "{words}: {e:?}");
        }
        // Still a replay of a recorded request against another URL.
        let (_, v) = resolve(&w("send X1 --url http://a.t/x")).unwrap().unwrap();
        assert_eq!(
            (v["from"].as_str(), v["url"].as_str()),
            (Some("X1"), Some("http://a.t/x"))
        );
    }

    #[test]
    fn binds_positionals_options_and_types() {
        let (d, v) = resolve(&w(
            "account otp add alice --secret JBSWY3DPEHPK3PXP --digits 8",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(d.name, "account.otp_add");
        assert_eq!(v["name"], "alice");
        assert_eq!(v["digits"], 8);
        let (d, v) = resolve(&w("account show bob")).unwrap().unwrap();
        assert_eq!(
            (d.name.as_str(), v["name"].as_str()),
            ("account.get", Some("bob"))
        );
        let (_, v) = resolve(&w("secret get api --reveal")).unwrap().unwrap();
        assert_eq!(v["reveal"], true);
        let e = resolve(&w("account new")).unwrap_err();
        assert_eq!(e.exit, exit::USAGE);
        let e = resolve(&w("account nw x")).unwrap_err();
        assert!(e.hint.contains("account new"), "{}", e.hint);
        let e = resolve(&w("account new x --rolee admin")).unwrap_err();
        assert!(e.hint.contains("--role"), "{}", e.hint);

        // The exchange of `send` is found after options and their values.
        for words in [
            "send --persona alice X1",
            "send --hooks X1",
            "send X1 --persona alice",
            "send --timeout=5 X1",
        ] {
            let (d, v) = resolve(&w(words)).unwrap().unwrap();
            assert_eq!(
                (d.name.as_str(), v["from"].as_str()),
                ("http.send", Some("X1")),
                "{words}"
            );
            assert!(v.get("req").is_none(), "{words}");
        }
        // Handle lists split on commas; header lines stay whole.
        let (_, v) = resolve(&w("job start authz --ids kage://ex/A,kage://ex/B"))
            .unwrap()
            .unwrap();
        assert_eq!(v["ids"], serde_json::json!(["kage://ex/A", "kage://ex/B"]));
        let (_, v) =
            resolve(&["persona", "set", "p", "--headers", "Cookie: a=b, c=d"].map(str::to_owned))
                .unwrap()
                .unwrap();
        assert_eq!(v["headers"], serde_json::json!(["Cookie: a=b, c=d"]));
        // JSON messages and regexes with commas stay one item.
        let (_, v) = resolve(
            &[
                "http",
                "ws",
                "wss://a.test/",
                "--messages",
                r#"{"op":"sub","ids":[1,2]}"#,
            ]
            .map(str::to_owned),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            v["messages"],
            serde_json::json!([r#"{"op":"sub","ids":[1,2]}"#])
        );
        let (_, v) = resolve(&["job", "start", "intruder", "--grep", "a{1,5}"].map(str::to_owned))
            .unwrap()
            .unwrap();
        assert_eq!(v["grep"], serde_json::json!(["a{1,5}"]));
        let (_, v) = resolve(&w("job start authz --ids a,b")).unwrap().unwrap();
        assert_eq!(v["ids"], serde_json::json!(["a", "b"]));
    }

    #[test]
    fn trailing_remote_token_file_and_project_are_global() {
        let (out, g) =
            globals(w("ws ls --remote 127.0.0.1:9 --token-file /t --project b")).unwrap();
        assert_eq!(out, w("ws ls"));
        assert_eq!(g.remote.as_deref(), Some("127.0.0.1:9"));
        assert_eq!(g.token_file.as_deref(), Some(Path::new("/t")));
        assert_eq!(g.project.as_deref(), Some("b"));
        let (out, g) = globals(w("ws ls --remote=127.0.0.1:9")).unwrap();
        assert_eq!(out, w("ws ls"));
        assert_eq!(g.remote.as_deref(), Some("127.0.0.1:9"));
        let e = globals(w("ws ls --remote")).err().unwrap();
        assert_eq!(e.exit, exit::USAGE);
        assert_eq!(e.message, "--remote needs a value");
    }

    #[test]
    fn send_bools_files_and_list_specs_bind() {
        let dir = std::env::temp_dir().join(format!("kage-bind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("r.json");
        std::fs::write(&file, r#"{"url":"http://a.test/"}"#).unwrap();
        let (_, v) = resolve(&w(&format!("send --req @{}", file.display())))
            .unwrap()
            .unwrap();
        assert!(v.get("from").is_none(), "{v}");
        assert_eq!(v["req"]["url"], "http://a.test/");
        let _ = std::fs::remove_dir_all(&dir);

        let (_, v) = resolve(&w("send --hooks true X1")).unwrap().unwrap();
        assert_eq!(
            (v["from"].as_str(), v["hooks"].as_bool()),
            (Some("X1"), Some(true))
        );
        let (_, v) = resolve(&w("send --hooks off X1")).unwrap().unwrap();
        assert_eq!(
            (v["from"].as_str(), v["hooks"].as_bool()),
            (Some("X1"), Some(false))
        );

        let (_, v) = resolve(&w("persona set p --headers Accept-Encoding:gzip,br"))
            .unwrap()
            .unwrap();
        assert_eq!(v["headers"], serde_json::json!(["Accept-Encoding:gzip,br"]));
        let (_, v) = resolve(&w("job start intruder --sets list:a,b"))
            .unwrap()
            .unwrap();
        assert_eq!(v["sets"], serde_json::json!(["list:a,b"]));
        let (_, v) = resolve(&w("job start intruder --sets wordlist:common"))
            .unwrap()
            .unwrap();
        assert_eq!(v["sets"], serde_json::json!(["wordlist:common"]));

        let (_, v) = resolve(&w("import spec f --vars a=1,b=2"))
            .unwrap()
            .unwrap();
        assert_eq!(v["vars"], serde_json::json!({"a": "1", "b": "2"}));
        let (_, v) = resolve(&["import", "spec", "f", "--vars", r#"{"a":1}"#].map(str::to_owned))
            .unwrap()
            .unwrap();
        assert_eq!(v["vars"], serde_json::json!({"a": 1}));
        let e = resolve(&w("import spec f --vars x")).unwrap_err();
        assert_eq!(e.exit, exit::USAGE);
    }

    #[test]
    fn effects_and_secrets_follow_the_arguments() {
        use kage_script::Effect;
        use serde_json::json;
        let t = find("rewrite.test").unwrap();
        assert_eq!(t.effect_of(&json!({"from": "x"})), Effect::Reads);
        assert_eq!(
            t.effect_of(&json!({"from": "x", "reveal": true})),
            Effect::Mutates
        );
        let r = find("issue.report").unwrap();
        assert_eq!(r.effect_of(&json!({})), Effect::Reads);
        assert_eq!(r.effect_of(&json!({"out": "r.md"})), Effect::Mutates);
        assert!(find("grpc.ls").unwrap().takes_secrets);
        assert!(find("grpc.describe").unwrap().takes_secrets);
    }

    #[test]
    fn b64_values_read_bytes() {
        let dir = std::env::temp_dir().join(format!("kage-b64-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("bytes.bin");
        std::fs::write(&file, [0x00, 0xff]).unwrap();
        let raw = format!("@b64:{}", file.display());
        assert_eq!(coerce("data", "string", &raw).unwrap(), "AP8=");
        // `@b64:` is allowed on `file_or_text` both locally and remotely.
        assert_eq!(
            coerce_with("qr", "file_or_text", &raw, false).unwrap(),
            "AP8="
        );
        assert_eq!(
            coerce_with("image", "file_or_text", &raw, true).unwrap(),
            "AP8="
        );
        assert_eq!(
            coerce_with("key", "file_or_text", &raw, false).unwrap(),
            "AP8="
        );
        let e = coerce("ids", "array", &raw).unwrap_err();
        assert_eq!(e.exit, exit::USAGE);
        assert_eq!(e.message, "@b64: gives base64 text; ids takes array");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_file_or_text_encodes_binary_images_and_keeps_text_keys() {
        let dir = std::env::temp_dir().join(format!("kage-remote-fot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("qr.png");
        let png_bytes = [0x89, 0x50, 0x4e, 0x47, 0x00, 0xff];
        std::fs::write(&img, png_bytes).unwrap();
        let key_file = dir.join("secret.key");
        std::fs::write(&key_file, "deadbeef01234567").unwrap();

        let img_str = img.display().to_string();
        assert_eq!(
            coerce_with("qr", "file_or_text", &img_str, true).unwrap(),
            "iVBORwD/"
        );
        assert_eq!(
            coerce_with("image", "file_or_text", &img_str, true).unwrap(),
            "iVBORwD/"
        );
        // Non-image `file_or_text` (e.g. `vault.import --key`) sends UTF-8 text verbatim.
        assert_eq!(
            coerce_with("key", "file_or_text", &key_file.display().to_string(), true).unwrap(),
            "deadbeef01234567"
        );
        // Inline base64 (not a local file) passes straight through.
        assert_eq!(
            coerce_with("qr", "file_or_text", "iVBORwD/", true).unwrap(),
            "iVBORwD/"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn globals_and_resolve_preserve_flag_shaped_values_and_double_dash() {
        // Value-taking options keep flag-shaped payloads instead of letting `globals` steal them.
        let (out, g) = globals(w("send --url http://127.0.0.1:80/ --body --json")).unwrap();
        assert!(!g.json);
        assert_eq!(out, w("send --url http://127.0.0.1:80/ --body --json"));
        let (_, v) = resolve(&out).unwrap().unwrap();
        assert_eq!(v["body"], "--json");

        // A second trailing `--json` outside the option value is still global.
        let (out, g) = globals(w("send --url http://127.0.0.1:80/ --body --json --json")).unwrap();
        assert!(g.json);
        let (_, v) = resolve(&out).unwrap().unwrap();
        assert_eq!(v["body"], "--json");

        // `--data` as the value of `--body` is not stolen (and does not swallow `--method`).
        let (out, g) = globals(w(
            "send --url http://127.0.0.1:80/ --body --data --method POST",
        ))
        .unwrap();
        assert!(g.data.is_none());
        let (_, v) = resolve(&out).unwrap().unwrap();
        assert_eq!(v["body"], "--data");
        assert_eq!(v["method"], "POST");

        // Bool options still let a following global flag be extracted.
        let (out, g) = globals(w("send --hooks --json X1")).unwrap();
        assert!(g.json);
        assert_eq!(out, w("send --hooks X1"));
        let (out, g) = globals(w("send --no-hooks --json X1")).unwrap();
        assert!(g.json);
        let (_, v) = resolve(&out).unwrap().unwrap();
        assert_eq!(
            (v["from"].as_str(), v["hooks"].as_bool()),
            (Some("X1"), Some(false))
        );

        // `--no-hooks true` binds `hooks=false` and `from="true"` (negated bool takes no value).
        let (_, v) = resolve(&w("send --no-hooks true")).unwrap().unwrap();
        assert_eq!(
            (v["from"].as_str(), v["hooks"].as_bool()),
            (Some("true"), Some(false))
        );

        // `-h` and `--help` as option values do not trigger help.
        let (_, v) = resolve(&w("send --url http://127.0.0.1:80/ --body -h"))
            .unwrap()
            .unwrap();
        assert_eq!(v["body"], "-h");
        let (_, v) = resolve(&w("send --url http://127.0.0.1:80/ --body --help"))
            .unwrap()
            .unwrap();
        assert_eq!(v["body"], "--help");
        assert!(
            resolve(&w("send --url http://127.0.0.1:80/ --help"))
                .unwrap()
                .is_none()
        );

        // `--` stops global scanning, help detection, and option parsing.
        let (out, g) = globals(w("codec decode -- --json")).unwrap();
        assert!(!g.json);
        assert_eq!(out, w("codec decode -- --json"));
        let (_, v) = resolve(&out).unwrap().unwrap();
        assert_eq!(v["data"], "--json");

        let (_, v) = resolve(&w("codec decode -- --payload")).unwrap().unwrap();
        assert_eq!(v["data"], "--payload");
        let (_, v) = resolve(&w("codec decode -- -h")).unwrap().unwrap();
        assert_eq!(v["data"], "-h");
        let (_, v) = resolve(&w("codec decode -- --")).unwrap().unwrap();
        assert_eq!(v["data"], "--");

        // `send` handles `--` by splicing `--from <id>` before `--`.
        let (_, v) = resolve(&w("send -- --ex-id")).unwrap().unwrap();
        assert_eq!(v["from"], "--ex-id");
        let (_, v) = resolve(&w("send --persona alice -- --ex-id"))
            .unwrap()
            .unwrap();
        assert_eq!(
            (v["from"].as_str(), v["persona"].as_str()),
            (Some("--ex-id"), Some("alice"))
        );

        // `account share` keeps `--to`/`--passphrase` values even when flag-shaped.
        let (out, g) = globals(w(
            "account share alice --to --json --passphrase --data --text",
        ))
        .unwrap();
        assert!(!g.json && g.text && g.data.is_none());
        assert_eq!(
            out,
            w("account share alice --to --json --passphrase --data")
        );
    }

    #[test]
    fn resolve_empty_words_returns_usage_error() {
        let (out, g) = globals(w("--json")).unwrap();
        assert!(g.json && out.is_empty());
        let err = resolve(&out).unwrap_err();
        assert_eq!(err.exit, exit::USAGE);
        assert_eq!(err.message, "missing verb");
        assert_eq!(err.hint, "kage --help");
    }

    #[test]
    fn array_coercion_accepts_bracket_regexes_payloads_and_wordlists() {
        let (_, v) = resolve(
            &[
                "job",
                "start",
                "intruder",
                "--from",
                "1-1",
                "--marker",
                "A",
                "--payloads",
                "[{{7*7}}]",
                "--grep",
                "[0-9]{3}",
            ]
            .map(str::to_owned),
        )
        .unwrap()
        .unwrap();
        assert_eq!(v["grep"], serde_json::json!(["[0-9]{3}"]));
        assert_eq!(v["payloads"], serde_json::json!(["[{{7*7}}]"]));

        // Valid JSON arrays still parse as JSON arrays.
        let (_, v) =
            resolve(&["job", "start", "intruder", "--payloads", r#"["a","b"]"#].map(str::to_owned))
                .unwrap()
                .unwrap();
        assert_eq!(v["payloads"], serde_json::json!(["a", "b"]));

        // `@file` wordlists whose first line starts with `[` fall back to line splitting.
        let dir = std::env::temp_dir().join(format!("kage-wordlist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wl = dir.join("list.txt");
        std::fs::write(&wl, "[admin]\nuser\n[guest]\n").unwrap();
        let (_, v) = resolve(&[
            "job".to_owned(),
            "start".to_owned(),
            "intruder".to_owned(),
            "--payloads".to_owned(),
            format!("@{}", wl.display()),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            v["payloads"],
            serde_json::json!(["[admin]", "user", "[guest]"])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aliases_resolve_and_show_in_group_help() {
        let (d, _) = resolve(&w("ws replay wss://a.test/")).unwrap().unwrap();
        assert_eq!(d.name, "http.ws");
        let (d, _) = resolve(&w("ws connect wss://a.test/")).unwrap().unwrap();
        assert_eq!(d.name, "ws.open");
        let help = group_help("ws");
        assert!(help.contains("Aliases:"), "{help}");
        assert!(
            help.contains(&format!("  {:<16} = kage http ws", "replay")),
            "{help}"
        );
        assert!(
            help.contains(&format!("  {:<16} = kage ws open", "connect")),
            "{help}"
        );
        let help = after_help(&["session"]);
        assert!(help.contains("ws"));
        assert!(!help.contains(" session,"), "{help}");
    }

    #[test]
    fn send_refuses_trailing_data_and_curl_short_flags() {
        for (args, verb) in [
            ("send ID --method POST --data u=1", "send"),
            ("send ID --data=u=1", "send"),
            ("http send ID --data u=1", "http send"),
            ("job start intruder --data u=1", "job start"),
            ("job start --kind=intruder --data u=1", "job start"),
            ("job start --data u=1 intruder", "job start"),
        ] {
            let err = globals(w(args)).err().expect(args);
            assert_eq!(err.code, "usage", "{args}: {err:?}");
            assert!(err.hint.contains("--body"), "{args}: {err:?}");
            assert!(
                err.hint.contains(&format!("kage --data DIR {verb}")),
                "{args}: {err:?}"
            );
        }
        // Direct `resolve` enforces the same refusal, and does not mis-hint other verbs.
        let err = resolve(&w("send ID --data u=1")).unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(err.hint.contains("--body"), "{err:?}");
        let err = resolve(&w("history ls --data /tmp/proj")).unwrap_err();
        assert!(!err.hint.contains("--body"), "{err:?}");

        // Trailing --data DIR stays valid on other body-declaring verbs and non-intruder jobs.
        for args in [
            "history ls --data /tmp/proj",
            "job start scan --host app.t --data /tmp/proj",
            "job start script --source 1 --data /tmp/proj",
            "oast new --data /tmp/proj",
            "icpt fwd 1 --data /tmp/proj",
            "persona login alice --from 1 --data /tmp/proj",
            "scan probe 1 --data /tmp/proj",
        ] {
            let (_, g) = globals(w(args)).expect(args);
            assert_eq!(g.data.as_deref(), Some(Path::new("/tmp/proj")), "{args}");
        }

        // An existing directory is accepted even on send, http send and job start intruder.
        let dir = std::env::temp_dir().join(format!("kage-dom-data-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ds = dir.to_str().unwrap();
        for prefix in ["send ID", "http send ID", "job start intruder"] {
            let (_, g) = globals(w(&format!("{prefix} --data {ds}"))).expect(prefix);
            assert_eq!(g.data.as_deref(), Some(dir.as_path()), "{prefix}");
        }
        let _ = std::fs::remove_dir_all(&dir);

        // `@gui` and a listed `@NAME` are projects; any other `@…` is curl's body file.
        let root = std::env::temp_dir().join(format!("kage-dom-at-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let shop = root.join("shop").join(projects::DATA_DIR);
        std::fs::create_dir_all(shop.join("_kaged")).unwrap();
        let list = Projects::at(root.join("state"));
        list.remember(&shop, 1).unwrap();
        for (data, project) in [
            ("@gui", true),
            ("@shop", true),
            ("@b.json", false),
            ("u=1", false),
        ] {
            assert_eq!(
                names_project(Path::new(data), Some(&list)),
                project,
                "{data}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);

        // Trailing --json stays visible in Globals even when globals_into returns an error.
        let mut g = Globals::default();
        let err = globals_into(w("send ID --data u=1 --json"), &mut g).unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(g.json && !g.text);

        // Curl-style short flags are rejected before `--` with the matching long flag.
        let err = resolve(&w("send -H X-A:b --url http://a.test/")).unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(err.hint.contains("--set-header"), "{err:?}");
        let err = resolve(&w("send ID -d a=1")).unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(err.hint.contains("--body"), "{err:?}");
        let err = resolve(&w("send ID -X POST")).unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(err.hint.contains("--method"), "{err:?}");
        let err = resolve(&w("send ID --header X-A:b")).unwrap_err();
        assert_eq!(err.code, "usage");
        assert!(err.hint.contains("--set-header"), "{err:?}");
    }

    #[test]
    fn unknown_top_level_verbs_suggest_builtins() {
        let builtins = ["ls", "show", "search", "project"];
        let err = resolve_with(&w("lst"), &builtins).unwrap_err();
        assert!(err.hint.contains("`kage ls`"), "{}", err.hint);
        let err = resolve_with(&w("shwo"), &builtins).unwrap_err();
        assert!(err.hint.contains("`kage show`"), "{}", err.hint);
    }

    #[test]
    fn job_start_kind_help_filters_options_and_stays_short() {
        let d = find("job.start").unwrap();
        let script = fn_help_for(d, "job start", Some("script"));
        assert!(script.contains("--source"), "{script}");
        assert!(script.contains("--timeout"), "{script}");
        assert!(!script.contains("--payloads"), "{script}");
        assert!(!script.contains("--cookie"), "{script}");
        assert!(script.contains("Example (CLI):"), "{script}");
        assert!(
            script.len() < 1500,
            "script help too long: {}",
            script.len()
        );

        let ws = fn_help_for(d, "job start", Some("ws_intruder"));
        assert!(ws.contains("--message") && ws.contains("--marker"), "{ws}");
        assert!(!ws.contains("--checks"), "{ws}");

        let scan = fn_help_for(d, "job start", Some("scan"));
        assert!(
            scan.contains("--builtin") && scan.contains("--host"),
            "{scan}"
        );
        assert!(!scan.contains("--payloads"), "{scan}");
        assert!(!scan.contains("Example (Rhai)"), "{scan}");

        let intruder = fn_help_for(d, "job start", Some("intruder"));
        assert!(
            intruder.contains("--marker") && !intruder.contains("--host"),
            "{intruder}"
        );
        assert!(!intruder.contains("--cookie"), "{intruder}");
        assert!(
            intruder.contains("--concurrency") && intruder.contains("Example (Rhai)"),
            "{intruder}"
        );

        // The doc lists every option under a kind, so none is missing from all kinds' help.
        let kinds = d.enums.iter().find(|(n, _)| *n == "kind").unwrap().1;
        let listed: HashSet<&str> = kinds
            .iter()
            .flat_map(|k| kind_options(d.doc, k).expect(k))
            .collect();
        for (name, _, _) in &d.options {
            assert!(listed.contains(name), "no kind lists {name}");
        }

        let full = fn_help(d, "job start");
        assert!(full.contains(VALUES_FOOTER), "{full}");
    }

    #[test]
    fn browser_start_and_set_window_flags_bind() {
        let (d, v) = resolve(&w("browser start alice --headless --restart"))
            .unwrap()
            .unwrap();
        assert_eq!(d.name, "browser.start");
        assert_eq!(v["name"], "alice");
        assert_eq!(v["headless"], true);
        assert_eq!(v["restart"], true);

        let (d, v) = resolve(&w("browser set alice --headed")).unwrap().unwrap();
        assert_eq!(d.name, "browser.set");
        assert_eq!(v["name"], "alice");
        assert_eq!(v["headed"], true);
    }
}

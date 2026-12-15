//! Registry-driven verbs: `kage <group> <sub> [ARGS] [--opt V]` calls `<group>.<sub>` with
//! positionals bound in parameter order and `--opt` values typed from the function's
//! descriptor (`kage account otp add alice --uri …` → `account.otp_add`). Help comes from the
//! same descriptors, so the CLI and `kage ref` never disagree.

use std::collections::{BTreeMap, HashSet};
use std::io::Read as _;
use std::path::Path;

use clap::builder::PossibleValuesParser;
use clap::{Arg, ArgAction, Command};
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
    s.push_str(&format!(
        "\nkage {group} <verb> --help for arguments; kage ref <words> to search all functions.\n"
    ));
    s
}

/// `kage --help`'s footer: the registry groups (minus those a built-in command `shadowed`),
/// exit codes and CI.
pub(crate) fn after_help(shadowed: &[&str]) -> String {
    format!(
        "Registry verbs (kage <group> --help): send, diff, {}. \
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
                if globals.contains(&long)
                    || matches!(long.as_str(), "help" | "version")
                    || !seen.insert(long.clone())
                {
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

fn fn_help(d: &FnDesc, verb: &str) -> String {
    let mut s = format!("kage {verb}");
    // `kage send [ID]`: the positional is the exchange (--from), not http.send's `req`.
    let send = verb == "send";
    if send {
        s.push_str(" [ID]");
    }
    for p in d.params.iter().filter(|p| !p.flatten && !send) {
        s.push_str(&if p.required {
            format!(" <{}>", p.name)
        } else {
            format!(" [{}]", p.name)
        });
    }
    s.push_str(&format!("\n\n{}\n", d.doc));
    let pos: Vec<_> = d.params.iter().filter(|p| !p.flatten && !send).collect();
    if send {
        s.push_str("\nArguments:\n  ID = --from (an exchange id or handle)\n");
    }
    if !pos.is_empty() {
        s.push_str("\nArguments:\n");
        for p in pos {
            s.push_str(&format!("  {:<18} {} {}\n", p.name, p.ty, p.doc));
        }
    }
    if !d.options.is_empty() {
        s.push_str("\nOptions:\n");
        for (k, ty, doc) in &d.options {
            s.push_str(&format!("  --{:<16} {ty} {doc}\n", k.replace('_', "-")));
        }
    }
    s.push_str(
        "\nValues: @FILE reads a file, @- stdin, @b64:FILE a file as base64. Arrays: JSON [..] (wrap objects: [{..}]), @FILE one item per line, a,b a plain word list, or repeat the flag; headers are never split. Maps: JSON {..} or k=v,k=v. Bools: --NAME, --NAME true|false, --no-NAME.\n",
    );
    if !d.example.is_empty() {
        s.push_str(&format!("\nExample (Rhai): {}\n", d.example));
    }
    s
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
pub(crate) fn bind(d: &FnDesc, words: &[String]) -> Result<Value, RpcError> {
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
        if !end_of_opts && let Some(flag) = w.strip_prefix("--").filter(|f| !f.is_empty()) {
            let (name, inline) = match flag.split_once('=') {
                Some((n, v)) => (n.replace('-', "_"), Some(v.to_owned())),
                None => (flag.replace('-', "_"), None),
            };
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
                let hint = kage_script::registry::suggest(
                    &name.replace('_', "-"),
                    known.iter().map(String::as_str),
                )
                .map(|s| format!("did you mean --{s}?"))
                .unwrap_or_default();
                return Err(usage(format!(
                    "{} has no option --{}",
                    d.name,
                    name.replace('_', "-")
                ))
                .with_hint(hint));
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
                .ok_or_else(|| usage(format!("{} takes no more arguments (got {w:?})", d.name)))?;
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
pub(crate) fn resolve(words: &[String]) -> Result<Option<(&'static FnDesc, Value)>, RpcError> {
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
                if let Some(flag) = w.strip_prefix("--").filter(|f| !f.is_empty()) {
                    let (takes_val, takes_bool) = option_takes_value(d, flag);
                    let bool_value = takes_bool && rest.get(i + 1).is_some_and(|n| is_bool_word(n));
                    i += if takes_val || bool_value { 2 } else { 1 };
                    continue;
                }
                let id = rest.remove(i);
                rest.splice(0..0, ["--from".to_owned(), id]);
                break;
            }
            return Ok(Some((d, bind(d, &rest)?)));
        }
        return Ok(Some((d, bind(d, rest)?)));
    }
    if !groups().contains(&group) {
        let gs = groups();
        let hint = kage_script::registry::suggest(group, gs.iter().copied())
            .map(|s| format!("did you mean `kage {s}`?"))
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
            if wants_help(d, args) {
                output::text(&fn_help(
                    d,
                    &format!(
                        "{group} {}",
                        subs[..n]
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                ));
                return Ok(None);
            }
            return Ok(Some((d, bind(d, args)?)));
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
        .map_or_else(
            || format!("kage {group} --help"),
            |s| format!("did you mean `kage {group} {s}`?"),
        );
    Err(usage(format!("unknown verb `{group} {}`", rest[0])).with_hint(hint))
}

/// The function `words` name (as [`resolve`] finds it), without binding or printing.
fn lookup(words: &[String]) -> Option<&'static FnDesc> {
    let group = words.first()?.as_str();
    match group {
        "send" => return find("http.send"),
        "diff" => return find("diff"),
        _ => {}
    }
    let subs: Vec<&str> = words[1..]
        .iter()
        .take_while(|w| !w.starts_with('-'))
        .take(3)
        .map(String::as_str)
        .collect();
    (1..=subs.len())
        .rev()
        .find_map(|n| find(&format!("{group}.{}", subs[..n].join("_"))))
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
pub(crate) fn globals(words: Vec<String>) -> Result<(Vec<String>, Globals), RpcError> {
    // A function with its own option (e.g. `kage codec decode --data X`, `kage send --body --json`)
    // keeps those flags and their values; `--` ends option scanning so everything after stays verbatim.
    let desc = lookup(&words);
    let is_share = words.len() >= 2 && words[0] == "account" && words[1] == "share";
    let mut g = Globals::default();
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
    Ok((out, g))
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
) -> Result<u8, RpcError> {
    if words.len() >= 2 && words[0] == "account" && words[1] == "share" {
        return share(fmt, data_flag, key, &words[2..]).await;
    }
    let Some((d, args)) = resolve(&words)? else {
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
}

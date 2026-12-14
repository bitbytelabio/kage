//! Schema recovery from validation errors when introspection is off (clairvoyance port).
//!
//! Safety: every probe document selects the unknown field `IAmWrongField` at the probed level,
//! so validation always fails and no resolver (mutations included) ever runs.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::Serialize;

use super::post_with_error_cap;
use crate::http::Transport;

/// Field that never exists; its error proves verbose validation and names the probed type.
pub const WRONG_FIELD: &str = "IAmWrongField";
const MAIN: &str = r"[_0-9A-Za-z\.\[\]!]+";
const REQUIRED: &str = r"required(, but it was not provided| but not provided)?\.";
const ARG_BUCKET: usize = 32;
const BUILTIN_SCALARS: [&str; 5] = ["String", "Int", "Float", "Boolean", "ID"];

struct Rx {
    field_skip: Vec<Regex>,
    valid_field: Vec<Regex>,
    single: Regex,
    double: Regex,
    multi: Regex,
    unknown_field: Regex,
    arg_single: Regex,
    arg_double: Regex,
    arg_multi: Regex,
    unknown_arg: Regex,
    /// `field`, `typeref`; index 0 and 5 mean an object type, 1 and 4 a leaf, 2 and 3 a
    /// missing field (on type `typeref`).
    typeref_field: Vec<Regex>,
    /// Required argument (`field`, `arg`, `typeref`).
    required_arg: Regex,
    /// Literal type errors naming the argument's type (`typeref`).
    typeref_arg: Vec<Regex>,
    wrong_typename: Regex,
    general_skip: Regex,
}

fn rx(body: &str) -> Regex {
    Regex::new(&format!("^(?:{body})$")).expect("static recovery regex")
}

static RX: LazyLock<Rx> = LazyLock::new(|| {
    let q = r#"['"]"#;
    let m = MAIN;
    let req = REQUIRED;
    let mean = r"\. Did you mean";
    Rx {
        field_skip: vec![
            rx(&format!(
                r"Field {q}{m}{q} must not have a selection since type {q}{m}{q} has no subfields\."
            )),
            rx(&format!(
                r"Field {q}{m}{q} argument {q}{m}{q} of type {q}{m}{q} is {req}"
            )),
            rx(&format!(
                r"Cannot query field {q}{m}{q} on type {q}{m}{q}\."
            )),
            rx(&format!(
                r"Cannot query field {q}{m}{q} on type {q}{m}{q}{mean} to use an inline fragment on {q}{m}{q}\?"
            )),
            rx(&format!(
                r"Cannot query field {q}{m}{q} on type {q}{m}{q}{mean} to use an inline fragment on {q}{m}{q} or {q}{m}{q}\?"
            )),
            rx(&format!(
                r"Cannot query field {q}{m}{q} on type {q}{m}{q}{mean} to use an inline fragment on ({q}{m}{q}, )+(or {q}{m}{q})?\?"
            )),
        ],
        valid_field: vec![
            rx(&format!(
                r"Field {q}(?P<field>{m}){q} of type {q}(?P<typeref>{m}){q} must have a selection of subfields{mean} {q}{m}( \{{ \.\.\. \}})?{q}\?"
            )),
            rx(&format!(
                r"Field {q}(?P<field>{m}){q} of type {q}(?P<typeref>{m}){q} must have a sub selection\."
            )),
        ],
        single: rx(&format!(
            r"Cannot query field {q}(?P<invalid_field>{m}){q} on type {q}{m}{q}{mean} {q}(?P<field>{m}){q}\?"
        )),
        double: rx(&format!(
            r"Cannot query field {q}(?P<invalid_field>{m}){q} on type {q}{m}{q}{mean} {q}(?P<one>{m}){q} or {q}(?P<two>{m}){q}\?"
        )),
        multi: rx(&format!(
            r"Cannot query field {q}(?P<invalid_field>{m}){q} on type {q}{m}{q}{mean} (?P<multi>({q}{m}{q}, )+)(or {q}(?P<last>{m}){q})?\?"
        )),
        unknown_field: rx(&format!(
            r"Cannot query field {q}(?P<invalid_field>{m}){q} on type .+"
        )),
        arg_single: rx(&format!(
            r"Unknown argument {q}(?P<invalid_arg>{m}){q} on field {q}{m}{q}(?: of type {q}{m}{q})?{mean} {q}(?P<arg>{m}){q}\?"
        )),
        arg_double: rx(&format!(
            r"Unknown argument {q}(?P<invalid_arg>{m}){q} on field {q}{m}{q}(?: of type {q}{m}{q})?{mean} {q}(?P<first>{m}){q} or {q}(?P<second>{m}){q}\?"
        )),
        arg_multi: rx(&format!(
            r"Unknown argument {q}(?P<invalid_arg>{m}){q} on field {q}{m}{q}(?: of type {q}{m}{q})?{mean} (?P<multi>({q}{m}{q}, )+)(or {q}(?P<last>{m}){q})?\?"
        )),
        unknown_arg: rx(&format!(
            r"Unknown argument {q}(?P<invalid_arg>{m}){q} on field .+"
        )),
        typeref_field: vec![
            rx(&format!(
                r"Field {q}(?P<field>{m}){q} of type {q}(?P<typeref>{m}){q} must have a selection of subfields{mean} {q}{m}( \{{ \.\.\. \}})?{q}\?"
            )),
            rx(&format!(
                r"Field {q}(?P<field>{m}){q} must not have a selection since type {q}(?P<typeref>{m}){q} has no subfields\."
            )),
            rx(&format!(
                r"Cannot query field {q}(?P<field>{m}){q} on type {q}(?P<typeref>{m}){q}\."
            )),
            rx(&format!(
                r"Cannot query field {q}(?P<field>{m}){q} on type {q}(?P<typeref>{m}){q}{mean} [^\?]+\?"
            )),
            rx(&format!(
                r"Field {q}(?P<field>{m}){q} of type {q}(?P<typeref>{m}){q} must not have a sub selection\."
            )),
            rx(&format!(
                r"Field {q}(?P<field>{m}){q} of type {q}(?P<typeref>{m}){q} must have a sub selection\."
            )),
        ],
        required_arg: rx(&format!(
            r"Field {q}(?P<field>{m}){q} argument {q}(?P<arg>{m}){q} of type {q}(?P<typeref>{m}){q} is {req}"
        )),
        typeref_arg: vec![
            rx(&format!(r"Expected type (?P<typeref>{m}), found .+\.")),
            rx(&format!(
                r"Expected value of type {q}(?P<typeref>{m}){q}, found .+\."
            )),
            rx(r"(?P<typeref>String|Int|Float|Boolean|ID) cannot represent .+"),
            rx(&format!(r"Enum {q}(?P<typeref>{m}){q} cannot represent .+")),
        ],
        wrong_typename: rx(&format!(
            r"Cannot query field {q}{WRONG_FIELD}{q} on type {q}(?P<typename>{m}){q}.(?: Did you mean .+)?"
        )),
        general_skip: rx(r"(String|Int|Float|Boolean|ID) cannot represent .+"),
    }
});

/// Recovery settings.
#[derive(Debug, Clone)]
pub struct RecoverConfig {
    /// Candidate field and argument names; anything but a bare GraphQL name is dropped, and
    /// so are repeats.
    pub candidates: Vec<String>,
    pub max_requests: usize,
    /// Levels below the root types to explore.
    pub max_depth: usize,
    /// Candidate fields per request.
    pub bucket: usize,
}

impl Default for RecoverConfig {
    fn default() -> Self {
        Self {
            candidates: Vec::new(),
            max_requests: 300,
            max_depth: 2,
            bucket: 64,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RecoveredArg {
    pub name: String,
    pub typeref: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RecoveredField {
    pub name: String,
    pub typeref: Option<String>,
    pub args: Vec<RecoveredArg>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Recovered {
    /// Operation (`query`, `mutation`, `subscription`) → root type name.
    pub roots: BTreeMap<String, String>,
    pub types: BTreeMap<String, Vec<RecoveredField>>,
    pub requests_used: usize,
    /// False when the request budget ran out or a request failed.
    pub complete: bool,
    /// Transport error that stopped recovery.
    pub error: Option<String>,
}

impl Recovered {
    /// Total recovered fields.
    pub fn fields_found(&self) -> usize {
        self.types.values().map(Vec::len).sum()
    }

    /// SDL of the recovered types; unknown types print as `Unknown`.
    pub fn to_sdl(&self) -> String {
        let mut out = String::new();
        let defaults = [
            ("query", "Query"),
            ("mutation", "Mutation"),
            ("subscription", "Subscription"),
        ];
        if defaults
            .iter()
            .any(|(op, d)| self.roots.get(*op).is_some_and(|n| n != d))
        {
            out.push_str("schema {\n");
            for (op, _) in defaults {
                if let Some(n) = self.roots.get(op) {
                    let _ = writeln!(out, "  {op}: {n}");
                }
            }
            out.push_str("}\n\n");
        }
        for (name, fields) in &self.types {
            let _ = writeln!(out, "type {name} {{");
            for f in fields {
                let ty = f.typeref.as_deref().unwrap_or("Unknown");
                if f.args.is_empty() {
                    let _ = writeln!(out, "  {}: {ty}", f.name);
                } else {
                    let args: Vec<String> = f
                        .args
                        .iter()
                        .map(|a| {
                            format!("{}: {}", a.name, a.typeref.as_deref().unwrap_or("Unknown"))
                        })
                        .collect();
                    let _ = writeln!(out, "  {}({}): {ty}", f.name, args.join(", "));
                }
            }
            out.push_str("}\n\n");
        }
        out.trim_end().to_owned() + "\n"
    }
}

#[derive(Debug, Default)]
struct FieldInfo {
    typeref: Option<String>,
    /// `Some(true)` object, `Some(false)` leaf.
    object: Option<bool>,
    args: BTreeMap<String, Option<String>>,
    required: BTreeSet<String>,
}

type Fields = BTreeMap<String, FieldInfo>;

/// Where a type sits: operation plus the selections leading to it.
#[derive(Clone)]
struct Ctx {
    op: &'static str,
    path: Vec<String>,
}

impl Ctx {
    fn doc(&self, inner: &str) -> String {
        let mut s = format!("{} {{ ", self.op);
        for p in &self.path {
            s.push_str(p);
            s.push_str(" { ");
        }
        s.push_str(inner);
        s.push(' ');
        s.push_str(WRONG_FIELD);
        for _ in &self.path {
            s.push_str(" }");
        }
        s.push_str(" }");
        s
    }
}

struct Prober<'a> {
    t: &'a dyn Transport,
    url: &'a str,
    headers: &'a [(String, String)],
    used: usize,
    max: usize,
    max_errors: usize,
    error: Option<String>,
    /// A probe was refused because the budget was spent.
    starved: bool,
}

impl Prober<'_> {
    /// Error messages of `doc`; `None` once the budget is spent or a request failed.
    async fn ask(&mut self, doc: String) -> Option<Vec<String>> {
        if self.error.is_some() {
            return None;
        }
        if self.used >= self.max {
            self.starved = true;
            return None;
        }
        self.used += 1;
        match post_with_error_cap(self.t, self.url, self.headers, &doc, self.max_errors).await {
            Ok(r) => Some(r.errors),
            Err(e) => {
                self.error = Some(e);
                None
            }
        }
    }
}

/// A bare GraphQL name.
fn valid_name(name: &str) -> bool {
    (name.starts_with('_') || name.starts_with(|c: char| c.is_ascii_alphabetic()))
        && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn is_recoverable_field(name: &str) -> bool {
    !name.starts_with("__") && name != WRONG_FIELD
}

fn wrong_typename(msgs: &[String]) -> Option<String> {
    msgs.iter().find_map(|m| {
        RX.wrong_typename
            .captures(m)
            .map(|c| c["typename"].to_owned())
    })
}

fn base_name(typeref: &str) -> &str {
    typeref.trim_matches(|c| c == '[' || c == ']' || c == '!')
}

/// Names in a `"a", "b", ` suggestion group plus the optional `last`.
fn suggestion_names(c: &Captures<'_>) -> Vec<String> {
    let mut out: Vec<String> = c["multi"]
        .split(", ")
        .map(|s| {
            s.trim_matches(|ch| ch == '"' || ch == '\'' || ch == ' ')
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(l) = c.name("last") {
        out.push(l.as_str().to_owned());
    }
    out
}

fn note_required(m: &str, fields: &mut Fields) -> bool {
    let Some(c) = RX.required_arg.captures(m) else {
        return false;
    };
    let field = &c["field"];
    if is_recoverable_field(field) {
        let f = fields.entry(field.to_owned()).or_default();
        f.args
            .insert(c["arg"].to_owned(), Some(c["typeref"].to_owned()));
        f.required.insert(c["arg"].to_owned());
    }
    true
}

/// Valid fields named by the errors of one bucket probe, plus bucket words no error mentions
/// (exact leaf fields produce no error) when the reply proves verbose validation.
fn collect_fields(msgs: &[String], bucket: &[String], fields: &mut Fields) {
    for m in msgs {
        if RX.general_skip.is_match(m) || note_required(m, fields) {
            continue;
        }
        if RX.field_skip.iter().any(|r| r.is_match(m)) {
            continue;
        }
        if let Some(c) = RX.valid_field.iter().find_map(|r| r.captures(m)) {
            let name = &c["field"];
            if is_recoverable_field(name) {
                let f = fields.entry(name.to_owned()).or_default();
                f.typeref = Some(c["typeref"].to_owned());
                f.object = Some(true);
            }
        } else if let Some(c) = RX.single.captures(m) {
            let name = &c["field"];
            if is_recoverable_field(name) {
                fields.entry(name.to_owned()).or_default();
            }
        } else if let Some(c) = RX.double.captures(m) {
            for name in [&c["one"], &c["two"]] {
                if is_recoverable_field(name) {
                    fields.entry(name.to_owned()).or_default();
                }
            }
        } else if let Some(c) = RX.multi.captures(m) {
            for n in suggestion_names(&c) {
                if is_recoverable_field(&n) {
                    fields.entry(n).or_default();
                }
            }
        }
    }
    if wrong_typename(msgs).is_some() {
        for w in bucket {
            if !is_recoverable_field(w) {
                continue;
            }
            let unknown = msgs.iter().any(|m| {
                RX.unknown_field
                    .captures(m)
                    .is_some_and(|c| c["invalid_field"] == **w)
            });
            if !unknown {
                fields.entry(w.clone()).or_default();
            }
        }
    }
}

/// Recovers the schema reachable from the root types with `cfg.candidates`.
pub async fn recover(
    t: &dyn Transport,
    url: &str,
    headers: &[(String, String)],
    cfg: &RecoverConfig,
) -> Result<Recovered, String> {
    let bucket = cfg.bucket.max(1);
    let mut p = Prober {
        t,
        url,
        headers,
        used: 0,
        max: cfg.max_requests,
        // Retain enough validation errors to always keep every candidate error plus `WRONG_FIELD`.
        max_errors: bucket.saturating_mul(2).saturating_add(64).max(128),
        error: None,
        starved: false,
    };
    // A candidate that is not a bare GraphQL name could break out of the selection and drop
    // the `IAmWrongField` sibling, so only names are kept (trimmed, first occurrence).
    let mut seen = HashSet::new();
    let candidates: Vec<String> = cfg
        .candidates
        .iter()
        .map(|n| n.trim())
        .filter(|n| valid_name(n) && is_recoverable_field(n) && seen.insert(*n))
        .map(str::to_owned)
        .collect();
    if candidates.is_empty() {
        return Err("no valid candidate names".into());
    }
    let mut out = Recovered::default();
    let mut types: BTreeMap<String, Fields> = BTreeMap::new();
    let mut queue: VecDeque<(Ctx, usize)> = VecDeque::new();

    for op in ["query", "mutation", "subscription"] {
        let ctx = Ctx {
            op,
            path: Vec::new(),
        };
        let Some(msgs) = p.ask(ctx.doc("__typename")).await else {
            break;
        };
        if let Some(name) = wrong_typename(&msgs) {
            out.roots.insert(op.to_owned(), name);
            queue.push_back((ctx, 0));
        }
    }
    if out.roots.is_empty() {
        if let Some(e) = p.error {
            return Err(e);
        }
        return Err(format!(
            "no root type identified: the server does not return \"Cannot query field \\\"{WRONG_FIELD}\\\"\" validation errors (masked errors or a non-graphql-js-style engine)"
        ));
    }

    // Fields and types of every reachable type first; arguments of root fields, which cost
    // one request per 32 candidates and field, only with the budget left.
    let mut visited: BTreeSet<String> = out.roots.values().cloned().collect();
    let mut root_types: Vec<(Ctx, String)> = Vec::new();
    while let Some((ctx, depth)) = queue.pop_front() {
        if p.error.is_some() {
            break;
        }
        let mut fields = Fields::new();
        let mut type_name = None;
        for chunk in candidates.chunks(bucket) {
            let Some(msgs) = p.ask(ctx.doc(&chunk.join(" "))).await else {
                break;
            };
            if type_name.is_none() {
                type_name = wrong_typename(&msgs);
            }
            collect_fields(&msgs, chunk, &mut fields);
        }
        let type_name = match (type_name, ctx.path.is_empty()) {
            (Some(n), _) => n,
            (None, true) => out.roots.get(ctx.op).cloned().unwrap_or_default(),
            (None, false) => continue,
        };
        probe_typerefs(&mut p, &ctx, &mut fields).await;
        if ctx.path.is_empty() {
            root_types.push((ctx.clone(), type_name.clone()));
        }
        if depth < cfg.max_depth {
            for (name, f) in &fields {
                if f.object != Some(true) {
                    continue;
                }
                let Some(tr) = &f.typeref else { continue };
                let target = base_name(tr);
                if BUILTIN_SCALARS.contains(&target) {
                    continue;
                }
                let Some(sel) = selection_with_stubs(name, f) else {
                    continue;
                };
                if !visited.insert(target.to_owned()) {
                    continue;
                }
                let mut path = ctx.path.clone();
                path.push(sel);
                queue.push_back((Ctx { op: ctx.op, path }, depth + 1));
            }
        }
        types.entry(type_name).or_default().extend(fields);
    }
    for (ctx, type_name) in &root_types {
        if p.error.is_some() {
            break;
        }
        if let Some(fields) = types.get_mut(type_name) {
            probe_args(&mut p, ctx, &candidates, fields).await;
        }
    }

    out.types = types
        .into_iter()
        .map(|(name, fields)| {
            let list = fields
                .into_iter()
                .map(|(fname, f)| RecoveredField {
                    name: fname,
                    typeref: f.typeref,
                    args: f
                        .args
                        .into_iter()
                        .map(|(a, ty)| RecoveredArg {
                            name: a,
                            typeref: ty,
                        })
                        .collect(),
                })
                .collect();
            (name, list)
        })
        .collect();
    out.requests_used = p.used;
    out.complete = !p.starved && p.error.is_none() && queue.is_empty();
    out.error = p.error;
    Ok(out)
}

/// `field(arg: stub, ...)` with stubs for required builtin-scalar arguments; `None` when a
/// required argument has another type.
fn selection_with_stubs(name: &str, f: &FieldInfo) -> Option<String> {
    let mut stubs = Vec::new();
    for arg in &f.required {
        let ty = f.args.get(arg).cloned().flatten()?;
        let lit = match base_name(&ty) {
            "ID" | "String" => "\"1\"",
            "Int" => "1",
            "Float" => "1.0",
            "Boolean" => "true",
            _ => return None,
        };
        stubs.push(format!("{arg}: {lit}"));
    }
    Some(if stubs.is_empty() {
        name.to_owned()
    } else {
        format!("{name}({})", stubs.join(", "))
    })
}

/// Fills the type of fields whose kind is unknown; drops names the server rejects.
async fn probe_typerefs(p: &mut Prober<'_>, ctx: &Ctx, fields: &mut Fields) {
    let pending: Vec<String> = fields
        .iter()
        .filter(|(_, f)| f.object.is_none())
        .map(|(n, _)| n.clone())
        .collect();
    for name in pending {
        let Some(msgs) = p.ask(ctx.doc(&format!("{name} {{ lol }}"))).await else {
            return;
        };
        let mut object_named = None;
        let mut missing = false;
        let f = fields.entry(name.clone()).or_default();
        for m in &msgs {
            if let Some(c) = RX.required_arg.captures(m)
                && c["field"] == *name
            {
                f.args
                    .insert(c["arg"].to_owned(), Some(c["typeref"].to_owned()));
                f.required.insert(c["arg"].to_owned());
                continue;
            }
            for (i, r) in RX.typeref_field.iter().enumerate() {
                let Some(c) = r.captures(m) else { continue };
                let (field, typeref) = (&c["field"], &c["typeref"]);
                match i {
                    1 | 4 if field == name => {
                        f.typeref = Some(typeref.to_owned());
                        f.object = Some(false);
                    }
                    0 | 5 if field == name => {
                        f.typeref = Some(typeref.to_owned());
                        f.object = Some(true);
                    }
                    2 | 3 if field == name => missing = true,
                    2 | 3 if field == "lol" => object_named = Some(typeref.to_owned()),
                    _ => {}
                }
                break;
            }
        }
        if missing {
            fields.remove(&name);
            continue;
        }
        if f.object.is_none()
            && let Some(obj) = object_named
        {
            f.object = Some(true);
            f.typeref = Some(obj);
            // The bare selection names the full type reference (`[User!]!`).
            let Some(msgs) = p.ask(ctx.doc(&name)).await else {
                return;
            };
            let f = fields.entry(name.clone()).or_default();
            if let Some(c) = msgs.iter().find_map(|m| {
                RX.typeref_field[0]
                    .captures(m)
                    .or_else(|| RX.typeref_field[5].captures(m))
                    .filter(|c| c["field"] == *name)
            }) {
                f.typeref = Some(c["typeref"].to_owned());
            }
        }
    }
}

/// Discovers the arguments of each field (root types only) and their types.
async fn probe_args(p: &mut Prober<'_>, ctx: &Ctx, candidates: &[String], fields: &mut Fields) {
    let names: Vec<String> = fields.keys().cloned().collect();
    for name in names {
        let sel = if fields[&name].object == Some(true) {
            " { __typename }"
        } else {
            ""
        };
        for chunk in candidates.chunks(ARG_BUCKET) {
            let args: Vec<String> = chunk.iter().map(|w| format!("{w}: 7")).collect();
            let Some(msgs) = p
                .ask(ctx.doc(&format!("{name}({}){sel}", args.join(", "))))
                .await
            else {
                return;
            };
            let f = fields.entry(name.clone()).or_default();
            let mut found = Vec::new();
            for m in &msgs {
                if let Some(c) = RX.required_arg.captures(m)
                    && c["field"] == *name
                {
                    f.args
                        .insert(c["arg"].to_owned(), Some(c["typeref"].to_owned()));
                    f.required.insert(c["arg"].to_owned());
                } else if let Some(c) = RX.arg_single.captures(m) {
                    found.push(c["arg"].to_owned());
                } else if let Some(c) = RX.arg_double.captures(m) {
                    found.push(c["first"].to_owned());
                    found.push(c["second"].to_owned());
                } else if let Some(c) = RX.arg_multi.captures(m) {
                    found.extend(suggestion_names(&c));
                }
            }
            if wrong_typename(&msgs).is_some() {
                for w in chunk {
                    let unknown = msgs.iter().any(|m| {
                        RX.unknown_arg
                            .captures(m)
                            .is_some_and(|c| c["invalid_arg"] == **w)
                    });
                    if !unknown {
                        found.push(w.clone());
                    }
                }
            }
            for a in found {
                f.args.entry(a).or_insert(None);
            }
        }
        let untyped: Vec<String> = fields[&name]
            .args
            .iter()
            .filter(|(_, ty)| ty.is_none())
            .map(|(a, _)| a.clone())
            .collect();
        for arg in untyped {
            let Some(ty) = probe_arg_type(p, ctx, &name, &arg, sel).await else {
                continue;
            };
            if let Some(f) = fields.get_mut(&name) {
                f.args.insert(arg, Some(ty));
            }
        }
    }
}

/// Type of `field(arg:)` from literal type errors; an argument taking both `7` and `"7"` is `ID`.
async fn probe_arg_type(
    p: &mut Prober<'_>,
    ctx: &Ctx,
    field: &str,
    arg: &str,
    sel: &str,
) -> Option<String> {
    for lit in ["7", "\"7\""] {
        let msgs = p
            .ask(ctx.doc(&format!("{field}({arg}: {lit}){sel}")))
            .await?;
        if let Some(t) = msgs
            .iter()
            .find_map(|m| RX.typeref_arg.iter().find_map(|r| r.captures(m)))
            .map(|c| c["typeref"].to_owned())
        {
            return Some(t);
        }
        wrong_typename(&msgs)?;
    }
    Some("ID".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpRequest, HttpResponse};
    use futures_util::future::BoxFuture;
    use serde_json::{Value, json};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn regexes_match_both_quote_styles() {
        let mut f = Fields::new();
        collect_fields(
            &[
                "Field \"users\" of type \"[User!]!\" must have a selection of subfields. Did you mean \"users { ... }\"?".into(),
                "Cannot query field \"emial\" on type \"User\". Did you mean \"email\"?".into(),
                "Cannot query field 'x' on type 'User'. Did you mean 'a' or 'b'?".into(),
                "Cannot query field \"y\" on type \"User\". Did you mean \"c\", \"d\", or \"e\"?".into(),
                "Field \"user\" argument \"id\" of type \"ID!\" is required, but it was not provided.".into(),
                "String cannot represent a non string value: 7".into(),
            ],
            &[],
            &mut f,
        );
        let names: Vec<&str> = f.keys().map(String::as_str).collect();
        assert_eq!(names, ["a", "b", "c", "d", "e", "email", "user", "users"]);
        assert_eq!(f["users"].typeref.as_deref(), Some("[User!]!"));
        assert_eq!(f["user"].args["id"].as_deref(), Some("ID!"));
        assert_eq!(
            wrong_typename(&["Cannot query field 'IAmWrongField' on type 'Query'.".into()])
                .as_deref(),
            Some("Query")
        );
        assert!(RX.arg_single.is_match(
            "Unknown argument \"filtr\" on field \"Query.users\". Did you mean \"filter\"?"
        ));
        let c = RX.typeref_arg[1]
            .captures("Expected value of type \"UserInput\", found 7.")
            .unwrap();
        assert_eq!(&c["typeref"], "UserInput");
    }

    // A graphql-js-style validator for a fixed schema, enough for the documents `recover` sends.
    type Schema = BTreeMap<
        &'static str,
        Vec<(
            &'static str,
            &'static str,
            Vec<(&'static str, &'static str)>,
        )>,
    >;

    fn schema() -> Schema {
        BTreeMap::from([
            (
                "Query",
                vec![
                    ("user", "User", vec![("id", "ID!")]),
                    ("users", "[User!]!", vec![]),
                    ("version", "String", vec![]),
                ],
            ),
            (
                "User",
                vec![
                    ("id", "ID!", vec![]),
                    ("email", "String", vec![]),
                    ("role", "String", vec![]),
                ],
            ),
            (
                "Mutation",
                vec![("deleteUser", "Boolean", vec![("id", "ID!")])],
            ),
        ])
    }

    #[derive(Debug)]
    enum Tok {
        Name(String),
        Str,
        Int,
        P(char),
    }

    fn lex(s: &str) -> Vec<Tok> {
        let c: Vec<char> = s.chars().collect();
        let mut i = 0;
        let mut out = Vec::new();
        while i < c.len() {
            let ch = c[i];
            if ch.is_whitespace() || ch == ',' {
                i += 1;
            } else if ch == '"' {
                i += 1;
                while c[i] != '"' {
                    i += 1;
                }
                i += 1;
                out.push(Tok::Str);
            } else if ch.is_ascii_digit() {
                while i < c.len() && (c[i].is_ascii_digit() || c[i] == '.') {
                    i += 1;
                }
                out.push(Tok::Int);
            } else if ch == '_' || ch.is_ascii_alphabetic() {
                let st = i;
                while i < c.len() && (c[i] == '_' || c[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                out.push(Tok::Name(c[st..i].iter().collect()));
            } else {
                out.push(Tok::P(ch));
                i += 1;
            }
        }
        out
    }

    struct Sel {
        name: String,
        args: Vec<(String, bool)>, // (name, is_string literal)
        sub: Option<Vec<Sel>>,
    }

    fn parse_sels(t: &[Tok], i: &mut usize) -> Vec<Sel> {
        assert!(matches!(t[*i], Tok::P('{')), "selection set expected");
        *i += 1;
        let mut out = Vec::new();
        while !matches!(t[*i], Tok::P('}')) {
            let Tok::Name(name) = &t[*i] else {
                panic!("name expected")
            };
            *i += 1;
            let mut args = Vec::new();
            if matches!(t[*i], Tok::P('(')) {
                *i += 1;
                while !matches!(t[*i], Tok::P(')')) {
                    let Tok::Name(a) = &t[*i] else {
                        panic!("arg name")
                    };
                    let is_str = matches!(t[*i + 2], Tok::Str);
                    args.push((a.clone(), is_str));
                    *i += 3;
                }
                *i += 1;
            }
            let sub = matches!(t[*i], Tok::P('{')).then(|| parse_sels(t, i));
            out.push(Sel {
                name: name.clone(),
                args,
                sub,
            });
        }
        *i += 1;
        out
    }

    fn distance(a: &str, b: &str) -> usize {
        let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        for i in 1..=a.len() {
            let mut cur = vec![i; b.len() + 1];
            for j in 1..=b.len() {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            }
            prev = cur;
        }
        prev[b.len()]
    }

    fn did_you_mean(input: &str, options: &[&str]) -> String {
        let threshold = input.len() * 4 / 10 + 1;
        let mut s: Vec<(usize, &str)> = options
            .iter()
            .map(|o| (distance(input, o), *o))
            .filter(|(d, _)| *d <= threshold)
            .collect();
        s.sort();
        let q: Vec<String> = s.iter().take(5).map(|(_, o)| format!("\"{o}\"")).collect();
        match q.len() {
            0 => String::new(),
            1 => format!(" Did you mean {}?", q[0]),
            2 => format!(" Did you mean {} or {}?", q[0], q[1]),
            n => format!(" Did you mean {}, or {}?", q[..n - 1].join(", "), q[n - 1]),
        }
    }

    fn validate(s: &Schema, ty: &str, sels: &[Sel], errs: &mut Vec<String>) {
        let fields = &s[ty];
        for sel in sels {
            if sel.name == "__typename" {
                continue;
            }
            let Some((_, fty, fargs)) = fields.iter().find(|f| f.0 == sel.name) else {
                let names: Vec<&str> = fields.iter().map(|f| f.0).collect();
                errs.push(format!(
                    "Cannot query field \"{}\" on type \"{ty}\".{}",
                    sel.name,
                    did_you_mean(&sel.name, &names)
                ));
                continue;
            };
            for (a, is_str) in &sel.args {
                match fargs.iter().find(|x| x.0 == a) {
                    None => {
                        let names: Vec<&str> = fargs.iter().map(|x| x.0).collect();
                        errs.push(format!(
                            "Unknown argument \"{a}\" on field \"{ty}.{}\".{}",
                            sel.name,
                            did_you_mean(a, &names)
                        ));
                    }
                    Some((_, aty)) => {
                        if base_name(aty) == "String" && !is_str {
                            errs.push("String cannot represent a non string value: 7".into());
                        }
                    }
                }
            }
            for (a, aty) in fargs {
                if aty.ends_with('!') && !sel.args.iter().any(|x| x.0 == *a) {
                    errs.push(format!(
                        "Field \"{}\" argument \"{a}\" of type \"{aty}\" is required, but it was not provided.",
                        sel.name
                    ));
                }
            }
            let base = base_name(fty);
            let leaf = BUILTIN_SCALARS.contains(&base);
            match (&sel.sub, leaf) {
                (Some(_), true) => errs.push(format!(
                    "Field \"{}\" must not have a selection since type \"{fty}\" has no subfields.",
                    sel.name
                )),
                (None, false) => errs.push(format!(
                    "Field \"{}\" of type \"{fty}\" must have a selection of subfields. Did you mean \"{} {{ ... }}\"?",
                    sel.name, sel.name
                )),
                (Some(sub), false) => validate(s, base, sub, errs),
                (None, true) => {}
            }
        }
    }

    struct Oracle {
        docs: Mutex<Vec<String>>,
        mutation_executed: AtomicBool,
    }

    impl Transport for Oracle {
        fn send<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, String>> {
            Box::pin(async move {
                let body: Value = serde_json::from_slice(&req.body).map_err(|e| e.to_string())?;
                let doc = body["query"].as_str().ok_or("no query")?.to_owned();
                self.docs.lock().unwrap().push(doc.clone());
                let toks = lex(&doc);
                let Tok::Name(op) = &toks[0] else {
                    return Err("op".into());
                };
                let s = schema();
                let root = match op.as_str() {
                    "query" => Some("Query"),
                    "mutation" => Some("Mutation"),
                    _ => None,
                };
                let mut errs = Vec::new();
                let mut i = 1;
                let sels = parse_sels(&toks, &mut i);
                match root {
                    Some(r) => validate(&s, r, &sels, &mut errs),
                    None => errs.push(format!(
                        "Schema is not configured to execute {op} operation."
                    )),
                }
                if errs.is_empty() && op == "mutation" {
                    self.mutation_executed.store(true, Ordering::SeqCst);
                }
                let errors: Vec<Value> = errs.iter().map(|m| json!({"message": m})).collect();
                Ok(HttpResponse {
                    status: if errors.is_empty() { 200 } else { 400 },
                    body: json!({"errors": errors}).to_string().into_bytes(),
                    ..HttpResponse::default()
                })
            })
        }
    }

    #[tokio::test]
    async fn recovers_schema_without_executing() {
        let oracle = Oracle {
            docs: Mutex::new(Vec::new()),
            mutation_executed: AtomicBool::new(false),
        };
        let words = [
            "id",
            "name",
            "user",
            "users",
            "version",
            "emial",
            "rol",
            "deleteUser",
            "account",
        ];
        let cfg = RecoverConfig {
            candidates: words.iter().map(|w| (*w).to_owned()).collect(),
            ..RecoverConfig::default()
        };
        let r = recover(&oracle, "http://x/graphql", &[], &cfg)
            .await
            .unwrap();
        let field = |t: &str, f: &str| -> Option<String> {
            r.types[t]
                .iter()
                .find(|x| x.name == f)
                .and_then(|x| x.typeref.clone())
        };
        assert_eq!(r.roots.get("query").map(String::as_str), Some("Query"));
        assert_eq!(
            r.roots.get("mutation").map(String::as_str),
            Some("Mutation")
        );
        assert!(!r.roots.contains_key("subscription"));
        let names =
            |t: &str| -> Vec<String> { r.types[t].iter().map(|f| f.name.clone()).collect() };
        assert_eq!(names("Query"), ["user", "users", "version"]);
        assert_eq!(names("User"), ["email", "id", "role"]);
        assert_eq!(names("Mutation"), ["deleteUser"]);
        assert_eq!(field("Query", "user").as_deref(), Some("User"));
        assert_eq!(field("Query", "users").as_deref(), Some("[User!]!"));
        assert_eq!(field("Query", "version").as_deref(), Some("String"));
        assert_eq!(field("User", "id").as_deref(), Some("ID!"));
        assert_eq!(field("User", "email").as_deref(), Some("String"));
        assert_eq!(field("Mutation", "deleteUser").as_deref(), Some("Boolean"));
        let user = r.types["Query"].iter().find(|f| f.name == "user").unwrap();
        assert_eq!(user.args.len(), 1);
        assert_eq!(user.args[0].typeref.as_deref(), Some("ID!"));
        assert!(r.complete, "budget not exhausted: {} used", r.requests_used);
        let sdl = r.to_sdl();
        assert!(
            sdl.contains("type Query {\n  user(id: ID!): User\n"),
            "{sdl}"
        );

        let docs = oracle.docs.lock().unwrap();
        assert_eq!(docs.len(), r.requests_used);
        for d in docs.iter() {
            assert!(d.contains(WRONG_FIELD), "probe without {WRONG_FIELD}: {d}");
        }
        assert!(
            !oracle.mutation_executed.load(Ordering::SeqCst),
            "a mutation passed validation"
        );
    }

    #[tokio::test]
    async fn fields_of_every_root_come_before_arguments() {
        let oracle = Oracle {
            docs: Mutex::new(Vec::new()),
            mutation_executed: AtomicBool::new(false),
        };
        let words = ["id", "user", "users", "version", "deleteUser"];
        // 3 root probes, Query fields + 1 type probe, Mutation fields + 1 type probe.
        let cfg = RecoverConfig {
            candidates: words.iter().map(|w| (*w).to_owned()).collect(),
            max_requests: 7,
            ..RecoverConfig::default()
        };
        let r = recover(&oracle, "http://x/graphql", &[], &cfg)
            .await
            .expect("recover");
        let mutation: Vec<(&str, Option<&str>)> = r.types["Mutation"]
            .iter()
            .map(|f| (f.name.as_str(), f.typeref.as_deref()))
            .collect();
        assert_eq!(mutation, [("deleteUser", Some("Boolean"))]);
        assert!(
            !r.complete,
            "arguments and User were left for lack of budget"
        );
    }

    #[tokio::test]
    async fn budget_marks_incomplete() {
        let oracle = Oracle {
            docs: Mutex::new(Vec::new()),
            mutation_executed: AtomicBool::new(false),
        };
        let cfg = RecoverConfig {
            candidates: vec!["user".into(), "version".into()],
            max_requests: 4,
            ..RecoverConfig::default()
        };
        let r = recover(&oracle, "http://x/graphql", &[], &cfg)
            .await
            .unwrap();
        assert_eq!(r.requests_used, 4);
        assert!(!r.complete);
    }

    #[test]
    fn collect_fields_keeps_leaf_quoted_in_unrelated_error_and_skips_meta() {
        let mut f = Fields::new();
        let msgs = vec![
            "Field \"user\" argument \"id\" of type \"ID!\" is required, but it was not provided."
                .into(),
            "Field \"user\" of type \"User\" must have a selection of subfields. Did you mean \"user { ... }\"?"
                .into(),
            "Cannot query field \"nope\" on type \"Query\". Did you mean \"__typename\" or \"email\"?"
                .into(),
            "Cannot query field \"IAmWrongField\" on type \"Query\".".into(),
        ];
        let bucket = vec![
            "id".into(),
            "Query".into(),
            "user".into(),
            "nope".into(),
            "__typename".into(),
            WRONG_FIELD.into(),
        ];
        collect_fields(&msgs, &bucket, &mut f);
        let names: Vec<&str> = f.keys().map(String::as_str).collect();
        assert_eq!(names, ["Query", "email", "id", "user"]);
        assert!(!f.contains_key("__typename"));
        assert!(!f.contains_key(WRONG_FIELD));
        assert!(!f.contains_key("nope"));
    }

    #[tokio::test]
    async fn recover_filters_meta_fields_and_wrong_field() {
        let oracle = Oracle {
            docs: Mutex::new(Vec::new()),
            mutation_executed: AtomicBool::new(false),
        };
        let cfg = RecoverConfig {
            candidates: vec![
                "__typename".into(),
                "__schema".into(),
                "__type".into(),
                WRONG_FIELD.into(),
                "version".into(),
            ],
            ..RecoverConfig::default()
        };
        let r = recover(&oracle, "http://x/graphql", &[], &cfg)
            .await
            .unwrap();
        for (ty, fields) in &r.types {
            for f in fields {
                assert!(
                    !f.name.starts_with("__") && f.name != WRONG_FIELD,
                    "unexpected meta/sentinel field {} on {ty}",
                    f.name
                );
            }
        }
        assert_eq!(r.types["Query"].len(), 1);
        assert_eq!(r.types["Query"][0].name, "version");
    }
}

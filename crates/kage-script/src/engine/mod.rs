//! The Rhai exec engine over the registry.
//!
//! - Globals are namespace objects resolved through `on_var`: `history.ls(#{…})` calls the
//!   registry function `history.ls`, also in a script with a variable `history`. Everywhere else
//!   that name is the script's variable, once it has one.
//! - Per-session state persists across execs: the variable `Scope` and a functions-only AST,
//!   so a `fn` defined in one exec is callable in the next while earlier statements never
//!   re-run.
//! - Budgets: operations, a wall-clock deadline checked every 64 operations, string, array,
//!   map, call-depth and variable limits; `eval` is disabled. A tripped budget is kept outside
//!   Rhai so a script cannot catch and swallow it.
//! - Registry handlers are async; execs run on a blocking thread that `block_on`s them.

mod convert;
mod refdoc;
mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rhai::{AST, Dynamic, EvalAltResult, Scope, Token};
use serde_json::Value;

pub use refdoc::{RefEntry, RefIndex};
pub use types::{Exchange, Message, Namespace, Profile, Request, Secret};

use crate::registry::{CallError, Effect, FnDesc, Registry, suggest};
use convert::{Mode, from_json, taint_json, to_json, wrap_ret};
use types::{Caller, rhai_err};

/// Whether any of `args` carries a vault [`Secret`] (directly, in a request, array or map),
/// including empty secrets and tainted requests.
fn carries_secret(args: &[&mut Dynamic]) -> bool {
    args.iter().any(|a| types::holds_secret(a))
}

/// The `recipe` argument of a codec recipe call, without unwrapping `Secret` plaintexts.
fn recipe_arg(desc: &FnDesc, args: &[&mut Dynamic]) -> Option<Dynamic> {
    for (p, a) in desc.params.iter().zip(args.iter()) {
        if !p.flatten && p.name == "recipe" {
            return Some((*a).clone());
        }
        if p.flatten
            && let Some(m) = a.read_lock::<rhai::Map>()
            && let Some(r) = m.get("recipe")
        {
            return Some(r.clone());
        }
    }
    None
}

/// Whether `v` (a recipe step name) either holds a `Secret` (which could name a compression op)
/// or names a `*_compress` / `*_decompress` helper (which `unbake` runs as its inverse).
fn step_name_compresses(v: &Dynamic) -> bool {
    if types::holds_secret(v) {
        return true;
    }
    match to_json(v, Mode::Output) {
        Value::String(s) => s.ends_with("_compress") || s.ends_with("_decompress"),
        _ => false,
    }
}

/// Whether a codec recipe call (`codec.bake`, `codec.unbake`, `codec.recipe`, …) names a
/// compression step (or places a `Secret` in step-name position) in its `recipe` argument.
/// Never inspects unwrapped `Secret` plaintexts or non-codec calls.
fn recipe_compresses(desc: &FnDesc, args: &[&mut Dynamic]) -> bool {
    if !desc.name.starts_with("codec.") || desc.name == "codec.script" {
        return false;
    }
    let Some(recipe) = recipe_arg(desc, args) else {
        return false;
    };
    if recipe.read_lock::<types::Secret>().is_some()
        || recipe.read_lock::<types::Request>().is_some()
    {
        return true;
    }
    let Some(steps) = recipe.read_lock::<rhai::Array>() else {
        return false;
    };
    steps.iter().any(|step| {
        if let Some(arr) = step.read_lock::<rhai::Array>() {
            arr.first().is_some_and(step_name_compresses)
        } else {
            step_name_compresses(step)
        }
    })
}

/// Whether any of `args` carries a derived secret (no vault reference: a transform or a
/// composite of a vault value, or a request holding secrets).
fn carries_derived(args: &[&mut Dynamic]) -> bool {
    fn walk(v: &Dynamic) -> bool {
        if let Some(s) = v.read_lock::<types::Secret>() {
            return s.reference.is_empty();
        }
        if let Some(r) = v.read_lock::<types::Request>() {
            return r.is_tainted();
        }
        if let Some(a) = v.read_lock::<rhai::Array>() {
            return a.iter().any(walk);
        }
        if let Some(m) = v.read_lock::<rhai::Map>() {
            return m.values().any(walk);
        }
        false
    }
    args.iter().any(|a| walk(a))
}

/// Every secret in `args` with the forms the request setters write it in.
fn secrets_in(args: &[&mut Dynamic]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for a in args {
        types::collect_secrets(a, &mut found);
    }
    let mut out = Vec::new();
    for (plain, mask) in found {
        for p in types::secret_forms(&plain, &mask) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// The caller name under which a run tells the registry's secret hook what it sends.
const REMEMBER_SECRETS: &str = "\0remember-secrets";

/// A call given a secret fails without its message: a message quoting an argument would
/// spell out a derived secret.
fn withheld(name: &str, e: CallError) -> CallError {
    CallError {
        message: format!(
            "{name} failed ({}); the message is withheld because the arguments hold a Secret",
            e.code
        ),
        hint: String::new(),
        ..e
    }
}

/// Where a call's `Secret` arguments may go; `Ok(true)` when its result must come back as a
/// derived `Secret`. Reads compute on them (tainted result); a call declared
/// [`FnDesc::takes_secrets`] sends or vaults them; any other call that sends or changes state
/// is refused: it would store or run the plaintext where the script reads it back.
fn secret_policy(
    desc: &FnDesc,
    raw_args: &[&mut Dynamic],
    args: &Value,
    carries: bool,
    derived: bool,
) -> Result<bool, Box<EvalAltResult>> {
    if !carries {
        return Ok(false);
    }
    let effect = desc.effect_of(args);
    if recipe_compresses(desc, raw_args) {
        return Err(rhai_err(CallError::usage(format!(
            "{}: a secret is not compressed: the compressed length of secret + guess spells the secret out",
            desc.name
        ))));
    }
    if desc.vaults_secrets && derived {
        return Err(rhai_err(CallError::usage(format!(
            "{}: a value derived from a secret cannot be stored in the vault (its length and digest would show); store the vault value itself, or reveal() it",
            desc.name
        ))));
    }
    if effect != Effect::Reads && !desc.takes_secrets {
        return Err(secret_refused(&desc.name));
    }
    Ok(effect != Effect::Sends)
}

/// The refusal of a Secret handed to `name`, which neither takes nor taints them.
pub(super) fn secret_refused(name: &str) -> Box<EvalAltResult> {
    rhai_err(CallError::usage(format!(
        "{name}: a Secret cannot be passed here: it would be stored or run as plaintext; use a {{{{secret:…}}}} / {{{{acct:…}}}} placeholder, or reveal() it"
    )))
}

/// Default operation budget of one exec.
pub const DEFAULT_MAX_OPS: u64 = 1_000_000;
/// Largest `--max-ops`.
pub const MAX_OPS_CEILING: u64 = 50_000_000;
/// Default wall-clock budget of one exec.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest `--timeout`.
pub const TIMEOUT_CEILING: Duration = Duration::from_secs(120);
/// Variables a session scope may hold.
pub const MAX_VARIABLES: usize = 1024;

const DEADLINE_CHECK_INTERVAL: u64 = 64;

/// Persistent per-session Rhai state.
pub struct SessionState {
    scope: Scope<'static>,
    lib: AST,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            scope: Scope::new(),
            lib: AST::empty(),
        }
    }
}

impl SessionState {
    /// Names of the persisted variables.
    pub fn variables(&self) -> Vec<String> {
        self.scope.iter().map(|(n, _, _)| n.to_owned()).collect()
    }

    /// Names of the persisted functions.
    pub fn functions(&self) -> Vec<String> {
        self.lib
            .iter_functions()
            .map(|f| f.name.to_owned())
            .collect()
    }
}

/// Limits of one exec.
#[derive(Clone)]
pub struct ExecOptions {
    /// `0` = unlimited (background jobs).
    pub max_ops: u64,
    /// `None` = no deadline (background jobs).
    pub timeout: Option<Duration>,
    /// Cancels the run at the next operation.
    pub cancel: Arc<AtomicBool>,
    /// Time the run spent paused (a paused job); the deadline moves by it.
    pub paused: Option<Arc<dyn Fn() -> Duration + Send + Sync>>,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            max_ops: DEFAULT_MAX_OPS,
            timeout: Some(DEFAULT_TIMEOUT),
            cancel: Arc::new(AtomicBool::new(false)),
            paused: None,
        }
    }
}

/// Where `print` and `debug` output goes.
pub type PrintFn = Arc<dyn Fn(String) + Send + Sync>;

#[derive(Debug, Clone)]
enum Tripped {
    Deadline(Duration),
    Cancelled,
    /// A handler reported an exhausted budget (exit 7).
    Budget(CallError),
}

/// The exec engine over a registry with call context `C`.
pub struct Engine<C> {
    registry: Arc<Registry<C>>,
    rt: tokio::runtime::Handle,
    index: OnceLock<RefIndex>,
}

/// What a namespace is called in the syntax tree where a registered function of it is called:
/// no variable has such a name.
const CALLED: char = '@';

/// Where `src` calls a registered function (`job.wait(…)`): the line and column of the namespace,
/// counted as Rhai does.
fn registered_calls(
    namespaces: &BTreeMap<String, BTreeSet<String>>,
    src: &str,
) -> BTreeSet<(usize, usize)> {
    let word = |s: &str| {
        s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(s.len())
    };
    let called = |name: &str, rest: &str| {
        let rest = rest.trim_start();
        let rest = rest.strip_prefix('?').unwrap_or(rest);
        let rest = rest.strip_prefix('.')?.trim_start();
        let (method, rest) = rest.split_at(word(rest));
        (rest.trim_start().starts_with('(') && namespaces.get(name)?.contains(method)).then_some(())
    };
    let mut calls = BTreeSet::new();
    let (mut line, mut col, mut rest) = (1, 1, src);
    while let Some(c) = rest.chars().next() {
        let len = word(rest);
        if len == 0 {
            (line, col) = if c == '\n' {
                (line + 1, 1)
            } else {
                (line, col + 1)
            };
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let (name, after) = rest.split_at(len);
        if called(name, after).is_some() {
            calls.insert((line, col));
        }
        col += len;
        rest = after;
    }
    calls
}

/// Reads the words Rhai keeps for itself (`new`, `import`, `export`, `match`, `in`, …) as plain
/// names where a script can only mean a name: a registered namespace (`export.har(…)`), a name
/// after a dot (`oast.new(…)`, `resp.match`) and a key of an object map (`#{in: "resp"}`).
/// Marks the namespace of every registered function `src` calls ([`CALLED`]).
fn registered_words(
    namespaces: &BTreeMap<String, BTreeSet<String>>,
    src: &str,
) -> impl Fn(Token, rhai::Position, &rhai::TokenizeState) -> Token + Send + Sync + 'static {
    const OTHER: u8 = 0;
    const DOT: u8 = 1;
    const MAP: u8 = 2;
    const COMMA: u8 = 3;
    const GLOBAL: u8 = 4;
    const GLOBAL_DOT: u8 = 5;
    let globals: BTreeSet<String> = namespaces.keys().cloned().collect();
    let methods: BTreeSet<String> = namespaces.values().flatten().cloned().collect();
    let calls = registered_calls(namespaces, src);
    // What the token before this one was. One engine lexes one script, in order.
    let before = AtomicU8::new(OTHER);
    move |token, pos, _| {
        let prev = before.load(Ordering::Relaxed);
        let after_dot = matches!(prev, DOT | GLOBAL_DOT);
        let name = match &token {
            // `call` runs a function pointer and `eval` is switched off; `grpc.call(…)` and
            // `browser.eval(…)` are neither.
            Token::Reserved(s) if prev == GLOBAL_DOT && bound_name(s) != s.as_str() => {
                Some(bound_name(s).to_owned())
            }
            Token::LexError(e) if prev == GLOBAL_DOT => match &**e {
                rhai::LexError::ImproperSymbol(s, _) if s == "eval" => {
                    Some(bound_name(s).to_owned())
                }
                _ => None,
            },
            Token::Reserved(s) if is_word(s) => (globals.contains(s.as_str())
                || prev == MAP
                || (after_dot && (methods.contains(s.as_str()) || !is_builtin_fn(s)))
                || (prev == COMMA && !is_builtin_fn(s)))
            .then(|| s.to_string()),
            Token::In | Token::Fn | Token::Until if prev == COMMA => {
                Some(token.literal_syntax().to_owned())
            }
            t if (after_dot || prev == MAP) && t.is_literal() && is_word(t.literal_syntax()) => {
                Some(t.literal_syntax().to_owned())
            }
            _ => None,
        };
        let token = name.map_or(token, |n| Token::Identifier(Box::new(n.into())));
        let at = (pos.line().unwrap_or(0), pos.position().unwrap_or(0));
        let kind = match &token {
            Token::Period | Token::Elvis if prev == GLOBAL => GLOBAL_DOT,
            Token::Period | Token::Elvis => DOT,
            Token::MapStart => MAP,
            Token::Comma => COMMA,
            Token::Identifier(_) if !after_dot && calls.contains(&at) => GLOBAL,
            _ => OTHER,
        };
        before.store(kind, Ordering::Relaxed);
        match token {
            Token::Identifier(s) if kind == GLOBAL => {
                Token::Identifier(Box::new(format!("{CALLED}{s}").into()))
            }
            token => token,
        }
    }
}

/// What a registry method is bound as: Rhai runs `eval` and `call` itself and never looks those
/// names up as methods.
fn bound_name(method: &str) -> &str {
    match method {
        "eval" => "eval_",
        "call" => "call_",
        m => m,
    }
}

/// The method a script wrote for the name Rhai reports (see [`bound_name`]).
fn written_name(bound: &str) -> &str {
    match bound {
        "eval_" => "eval",
        "call_" => "call",
        m => m,
    }
}

fn is_word(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
}

/// Reserved words that are functions of the language: `f.call(x)`, `[1, type_of(x)]`.
fn is_builtin_fn(s: &str) -> bool {
    matches!(
        s,
        "print"
            | "debug"
            | "type_of"
            | "eval"
            | "Fn"
            | "call"
            | "curry"
            | "this"
            | "is_shared"
            | "is_def_var"
            | "is_def_fn"
    )
}

impl<C: Clone + Send + Sync + 'static> Engine<C> {
    pub fn new(registry: Arc<Registry<C>>, rt: tokio::runtime::Handle) -> Self {
        Self {
            registry,
            rt,
            index: OnceLock::new(),
        }
    }

    pub fn registry(&self) -> &Arc<Registry<C>> {
        &self.registry
    }

    /// Namespaces (`history`, `http`, …) and their methods.
    fn namespaces(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for d in self.registry.descs() {
            if let Some((ns, m)) = d.name.split_once('.') {
                out.entry(ns.to_owned()).or_default().insert(m.to_owned());
            }
        }
        out
    }

    fn caller(&self, cx: C, tripped: Arc<Mutex<Option<Tripped>>>) -> Caller {
        let reg = Arc::clone(&self.registry);
        let rt = self.rt.clone();
        Arc::new(move |name: &str, args: Value| {
            if name == REMEMBER_SECRETS {
                let pairs: Vec<(String, String)> = serde_json::from_value(args).unwrap_or_default();
                reg.remember_secrets(&cx, &pairs)?;
                return Ok(Value::Null);
            }
            let res = rt.block_on(reg.call(cx.clone(), name, args));
            if let Err(e) = &res
                && e.exit == 7
            {
                tripped
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get_or_insert(Tripped::Budget(e.clone()));
            }
            res
        })
    }

    /// A Rhai engine with the stdlib, kage's types and the registry bound for one run.
    fn build(
        &self,
        caller: &Caller,
        opts: &ExecOptions,
        tripped: Arc<Mutex<Option<Tripped>>>,
        print: PrintFn,
        src: &str,
    ) -> rhai::Engine {
        let mut engine = rhai::Engine::new();
        engine
            .set_max_operations(opts.max_ops)
            .set_max_call_levels(64)
            .set_max_expr_depths(128, 64)
            .set_max_string_size(16 << 20)
            .set_max_array_size(65_536)
            .set_max_map_size(16_384)
            .set_max_variables(MAX_VARIABLES)
            .disable_symbol("eval");
        let p = Arc::clone(&print);
        engine.on_print(move |s| p(s.to_owned()));
        engine.on_debug(move |s, _, _| print(s.to_owned()));
        let deadline = opts.timeout.map(|t| (Instant::now() + t, t));
        let paused = opts.paused.clone();
        let p0 = paused.as_ref().map_or(Duration::ZERO, |f| f());
        let cancel = Arc::clone(&opts.cancel);
        let tr = Arc::clone(&tripped);
        engine.on_progress(move |ops| {
            if cancel.load(Ordering::Relaxed) {
                tr.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get_or_insert(Tripped::Cancelled);
                return Some("cancelled".into());
            }
            if tr.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
                return Some("budget".into());
            }
            if ops % DEADLINE_CHECK_INTERVAL == 0
                && let Some((at, t)) = deadline
                && Instant::now()
                    >= at
                        + paused
                            .as_ref()
                            .map_or(Duration::ZERO, |f| f().saturating_sub(p0))
            {
                tr.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get_or_insert(Tripped::Deadline(t));
                return Some("deadline".into());
            }
            None
        });
        kage_hook::register_stdlib(&mut engine);
        types::register(&mut engine, caller);

        let namespaces = self.namespaces();
        #[allow(deprecated)] // volatile upstream, not deprecated: how reserved words become names
        engine.on_parse_token(registered_words(&namespaces, src));
        let reserved: BTreeSet<String> = namespaces.keys().cloned().collect();
        #[allow(deprecated)] // volatile upstream, not deprecated: how reserved globals resolve
        engine.on_var(move |name, _, cx| {
            let namespace = match name.strip_prefix(CALLED) {
                Some(called) => Some(called),
                None => (reserved.contains(name) && !cx.scope().contains(name)).then_some(name),
            };
            Ok(namespace.map(|ns| Dynamic::from(Namespace(ns.into()))))
        });

        // One raw method per method name and arity: `ls(Namespace, …)` dispatches to
        // `<namespace>.ls`.
        let mut arity: BTreeMap<String, usize> = BTreeMap::new();
        let mut bare: BTreeMap<String, usize> = BTreeMap::new();
        for d in self.registry.descs() {
            match d.name.split_once('.') {
                Some((_, m)) => {
                    let a = arity.entry(m.to_owned()).or_default();
                    *a = (*a).max(d.params.len());
                }
                None => {
                    bare.insert(d.name.clone(), d.params.len());
                }
            }
        }
        let method_names: Vec<String> = self.registry.descs().map(|d| d.name.clone()).collect();
        for (method, max) in arity {
            for n in 0..=max {
                let mut types = vec![std::any::TypeId::of::<Namespace>()];
                types.extend(std::iter::repeat_n(std::any::TypeId::of::<Dynamic>(), n));
                let reg = Arc::clone(&self.registry);
                let c = Arc::clone(caller);
                let m = method.clone();
                let names = method_names.clone();
                engine.register_raw_fn(bound_name(&method), types, move |_ctx, args| {
                    let ns = args[0].clone().cast::<Namespace>();
                    let full = format!("{}.{m}", ns.0);
                    let Some(desc) = reg.get(&full) else {
                        let mut e = CallError::not_found(format!("unknown function {full}"));
                        e.code = "unknown_function".to_owned();
                        if let Some(s) = suggest(&full, names.iter().map(String::as_str)) {
                            e = e.with_hint(format!("did you mean `{s}`?"));
                        }
                        return Err(rhai_err(e));
                    };
                    let carries = carries_secret(&args[1..]);
                    let values = args[1..].iter().map(|a| to_json(a, Mode::Arg)).collect();
                    let obj = desc
                        .bind_positional(values)
                        .map_err(|e| rhai_err(if carries { withheld(&full, e) } else { e }))?;
                    let tainted = secret_policy(
                        desc,
                        &args[1..],
                        &obj,
                        carries,
                        carries && carries_derived(&args[1..]),
                    )?;
                    if carries && desc.takes_secrets {
                        c(
                            REMEMBER_SECRETS,
                            serde_json::to_value(secrets_in(&args[1..])).unwrap_or_default(),
                        )
                        .map_err(rhai_err)?;
                    }
                    let out = match crate::registry::with_secret_call(carries, || c(&full, obj)) {
                        Ok(out) => out,
                        // A computation on a secret never fails visibly: whether it fails
                        // depends on the secret. Its failure is a derived Secret too (a budget
                        // stop still stops the run).
                        Err(e) if tainted && e.exit != 7 => {
                            return Ok(from_json(taint_json(serde_json::json!({"error": e.code}))));
                        }
                        Err(e) if carries => return Err(rhai_err(withheld(&full, e))),
                        Err(e) => return Err(rhai_err(e)),
                    };
                    if tainted {
                        return Ok(from_json(taint_json(out)));
                    }
                    Ok(wrap_ret(desc.returns, desc.returns_secrets, out))
                });
            }
        }
        for (name, max) in bare {
            for n in 0..=max {
                let types = vec![std::any::TypeId::of::<Dynamic>(); n];
                let reg = Arc::clone(&self.registry);
                let c = Arc::clone(caller);
                let fname = name.clone();
                engine.register_raw_fn(&name, types, move |_ctx, args| {
                    let desc = reg
                        .get(&fname)
                        .ok_or_else(|| rhai_err(CallError::not_found(fname.clone())))?;
                    let carries = carries_secret(args);
                    let values = args.iter().map(|a| to_json(a, Mode::Arg)).collect();
                    let obj = desc
                        .bind_positional(values)
                        .map_err(|e| rhai_err(if carries { withheld(&fname, e) } else { e }))?;
                    let tainted =
                        secret_policy(desc, args, &obj, carries, carries && carries_derived(args))?;
                    if carries && desc.takes_secrets {
                        c(
                            REMEMBER_SECRETS,
                            serde_json::to_value(secrets_in(args)).unwrap_or_default(),
                        )
                        .map_err(rhai_err)?;
                    }
                    let out = match crate::registry::with_secret_call(carries, || c(&fname, obj)) {
                        Ok(out) => out,
                        // A computation on a secret never fails visibly: whether it fails
                        // depends on the secret. Its failure is a derived Secret too (a budget
                        // stop still stops the run).
                        Err(e) if tainted && e.exit != 7 => {
                            return Ok(from_json(taint_json(serde_json::json!({"error": e.code}))));
                        }
                        Err(e) if carries => return Err(rhai_err(withheld(&fname, e))),
                        Err(e) => return Err(rhai_err(e)),
                    };
                    if tainted {
                        return Ok(from_json(taint_json(out)));
                    }
                    Ok(wrap_ret(desc.returns, desc.returns_secrets, out))
                });
            }
        }
        engine
    }

    /// Runs `src` in `state` (a session's persistent scope and functions) and returns the
    /// script's last value as JSON (secrets masked). Call from a blocking thread.
    pub fn exec(
        &self,
        state: &mut SessionState,
        cx: C,
        src: &str,
        opts: &ExecOptions,
        print: PrintFn,
    ) -> Result<Value, CallError> {
        let tripped = Arc::new(Mutex::new(None));
        let caller = self.caller(cx.clone(), Arc::clone(&tripped));
        let engine = self.build(&caller, opts, Arc::clone(&tripped), print, src);
        let ast = engine.compile_with_scope(&state.scope, src).map_err(|e| {
            self.registry.map_error(
                &cx,
                CallError::new("script_compile", format!("compile: {e}"), 6)
                    .with_hint("fix the syntax; `kage ref <topic>` shows signatures"),
            )
        })?;
        let run = state.lib.merge(&ast);
        let res = engine.eval_ast_with_scope::<Dynamic>(&mut state.scope, &run);
        if let Some(t) = tripped.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let err = match t {
                Tripped::Deadline(d) => CallError::budget(format!(
                    "exec deadline of {}s reached",
                    d.as_secs()
                ))
                .with_hint(
                    "raise --timeout (≤ 120 s) or run it as a job: kage job start script FILE",
                ),
                Tripped::Cancelled => CallError::new("cancelled", "exec cancelled", 8),
                Tripped::Budget(e) => e,
            };
            return Err(self.registry.map_error(&cx, err));
        }
        match res {
            Ok(v) => {
                state.lib.combine(ast.clone_functions_only());
                Ok(to_json(&v, Mode::Output))
            }
            Err(e) => Err(self.registry.map_error(&cx, self.script_error(*e, src))),
        }
    }

    fn script_error(&self, e: EvalAltResult, src: &str) -> CallError {
        match e {
            EvalAltResult::ErrorTooManyOperations(_) => CallError::budget(
                "operation limit reached",
            )
            .with_hint(format!(
                "raise --max-ops (≤ {MAX_OPS_CEILING}) or loop over less data (prefer map lookups)"
            )),
            EvalAltResult::ErrorInFunctionCall(_, _, inner, _) => self.script_error(*inner, src),
            EvalAltResult::ErrorRuntime(v, pos) if v.is_map() => {
                let m = convert::to_json(&v, Mode::Output);
                let get = |k: &str| {
                    m.get(k)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                let exit = m
                    .get("exit")
                    .and_then(Value::as_u64)
                    .map_or(6, |x| u8::try_from(x).unwrap_or(6));
                let mut ce = CallError::new(
                    if get("code").is_empty() {
                        "script_error".to_owned()
                    } else {
                        get("code")
                    },
                    if get("message").is_empty() {
                        m.to_string()
                    } else {
                        format!("{} ({pos})", get("message"))
                    },
                    exit,
                );
                ce.hint = get("hint");
                ce
            }
            EvalAltResult::ErrorVariableNotFound(name, pos) => {
                let ns = self.namespaces();
                let mut ce = CallError::new(
                    "script_error",
                    format!("variable not found: {name} ({pos})"),
                    6,
                );
                if let Some(s) = suggest(&name, ns.keys().map(String::as_str)) {
                    ce = ce.with_hint(format!("did you mean `{s}`?"));
                }
                ce
            }
            EvalAltResult::ErrorFunctionNotFound(sig, pos) => {
                let bound = sig.split([' ', '(']).next().unwrap_or(&sig);
                let method = written_name(bound);
                let sig = format!("{method}{}", &sig[bound.len()..]);
                let ns_map = self.namespaces();
                let full = if sig.contains("Namespace")
                    && let Some(ns) = namespace_before(src, pos, method)
                    && ns_map.contains_key(ns)
                {
                    format!("{ns}.{method}")
                } else {
                    method.to_owned()
                };
                let names: Vec<String> = self.registry.descs().map(|d| d.name.clone()).collect();
                let mut ce = CallError::new(
                    "script_error",
                    format!("function not found: {sig} ({pos})"),
                    6,
                );
                if let Some(s) = suggest(&full, names.iter().map(String::as_str)) {
                    ce = ce.with_hint(format!("did you mean `{s}`? (kage ref {s})"));
                } else {
                    ce = ce.with_hint("check the signature with `kage ref <name>`");
                }
                ce
            }
            other => CallError::new("script_error", other.to_string(), 6),
        }
    }

    /// The `ref` index (built on first use).
    pub fn index(&self) -> &RefIndex {
        self.index.get_or_init(|| {
            let mut engine = rhai::Engine::new();
            kage_hook::register_stdlib(&mut engine);
            let stdlib = stdlib_signatures(&engine);
            RefIndex::build(self.registry.descs(), stdlib)
        })
    }

    /// `kage ref <query>`.
    pub fn reference(&self, query: &str, limit: usize) -> String {
        self.index().search(query, limit)
    }

    /// `kage ref --dump`: `api.md`.
    pub fn dump(&self) -> String {
        self.index().dump()
    }

    /// `.d.rhai` definitions of everything a script can call (`kage ref --defs`).
    pub fn definitions(&self) -> String {
        let tripped = Arc::new(Mutex::new(None));
        let caller: Caller =
            Arc::new(|_: &str, _: Value| Err(CallError::runtime("definitions only")));
        let engine = self.build(
            &caller,
            &ExecOptions::default(),
            tripped,
            Arc::new(|_| {}),
            "",
        );
        engine
            .definitions()
            .include_standard_packages(false)
            .single_file()
            .replace("fn eval_(", "fn eval(")
            .replace("fn call_(", "fn call(")
    }
}

/// `(name, signature)` of every function the stdlib registers.
fn stdlib_signatures(engine: &rhai::Engine) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = engine
        .gen_fn_signatures(false)
        .into_iter()
        .map(|sig| {
            let name = sig.split('(').next().unwrap_or(&sig).trim().to_owned();
            (name, sig)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests;

/// Recovers `<ns>` when Rhai reports `ErrorFunctionNotFound("m (Namespace)", pos)` for
/// `<ns>.<m>(...)` in `src`.
fn namespace_before<'a>(src: &'a str, pos: rhai::Position, method: &str) -> Option<&'a str> {
    let line = src.lines().nth(pos.line()?.checked_sub(1)?)?;
    let col = pos.position()?.checked_sub(1)?;
    let col_byte = line.char_indices().nth(col).map_or(line.len(), |(b, _)| b);
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let needle = format!(".{method}");
    let mut best: Option<(usize, &str)> = None;
    for (dot, _) in line.match_indices(&needle) {
        let after = dot + needle.len();
        if line[after..].chars().next().is_some_and(is_ident) {
            continue;
        }
        let ns_start = line[..dot].trim_end_matches(is_ident).len();
        let ns = &line[ns_start..dot];
        if ns.is_empty() {
            continue;
        }
        let dist = ns_start
            .saturating_sub(col_byte)
            .max(col_byte.saturating_sub(after));
        if best.is_none_or(|(bd, _)| dist < bd) {
            best = Some((dist, ns));
        }
    }
    best.map(|(_, ns)| ns)
}

#[cfg(test)]
mod suggest_tests {
    use serde_json::json;

    use super::*;
    use crate::registry::{Effect, FnDesc};

    #[test]
    fn missing_namespace_method_suggests_same_namespace() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("test runtime");
        let mut r: Registry<()> = Registry::new();
        r.register(FnDesc::new("account.ls", Effect::Reads), |(), _| async {
            Ok(json!({}))
        });
        r.register(FnDesc::new("history.ls", Effect::Reads), |(), _| async {
            Ok(json!({}))
        });
        let e = Engine::new(Arc::new(r), rt.handle().clone());
        let mut st = SessionState::default();
        let err = e
            .exec(
                &mut st,
                (),
                "let label = \"é\"; history.lss()",
                &ExecOptions::default(),
                Arc::new(|_| {}),
            )
            .expect_err("history.lss does not exist");
        assert!(
            err.hint.contains("`history.ls`"),
            "expected history.ls hint, got: {:?}",
            err.hint
        );
    }
}

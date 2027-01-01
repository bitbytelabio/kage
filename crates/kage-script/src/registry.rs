//! The function registry: descriptors plus JSON handlers, free of Rhai.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Map, Value};

/// What calling a function does; read-only sessions (project links) may only run `Reads`.
/// Ordered weakest first: `Reads < Mutates < Sends`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Reads,
    Mutates,
    Sends,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Reads => "reads",
            Effect::Mutates => "mutates",
            Effect::Sends => "sends",
        }
    }
}

/// One parameter of a function.
#[derive(Debug, Clone, Serialize)]
pub struct Param {
    pub name: &'static str,
    /// Type in Rhai terms: `string`, `int`, `bool`, `map`, `array`, `Exchange`, `Request`, `any`.
    pub ty: &'static str,
    pub doc: &'static str,
    pub required: bool,
    /// The argument is an options map merged into the call's argument object, so
    /// `history.ls(#{host: "a"})` calls with `{"host":"a"}`.
    pub flatten: bool,
}

/// A registered function.
#[derive(Debug, Clone, Serialize)]
pub struct FnDesc {
    /// Dotted name: `<global>.<method>` (`history.ls`) or a bare name (`diff`).
    pub name: String,
    pub params: Vec<Param>,
    pub returns: &'static str,
    pub doc: &'static str,
    pub example: &'static str,
    pub effect: Effect,
    /// Option keys a flattened options map accepts, `name: type — doc`.
    pub options: Vec<(&'static str, &'static str, &'static str)>,
    /// May delete or overwrite state (MCP `destructiveHint`).
    pub destructive: bool,
    /// Repeating the call with the same arguments has no further effect (MCP `idempotentHint`).
    pub idempotent: bool,
    /// Options that, when set ([`Args::flag`], fails closed), raise the call's effect.
    #[serde(skip)]
    pub escalations: Vec<(&'static str, Effect)>,
    /// Optional per-call effect override (e.g. `cached: true` keeping a polling function read-only).
    #[serde(skip)]
    pub effect_fn: Option<fn(&Value) -> Effect>,
    /// Allowed string values for closed-enum arguments/options (emitted in `json_schema` and
    /// checked in `check_args`).
    #[serde(skip)]
    pub enums: Vec<(&'static str, &'static [&'static str])>,
    /// A script's `Secret` values may be passed as plaintext: the call sends them in a request
    /// or keeps them in the vault. Other calls that send or change state refuse them (they
    /// would store or run them where the script can read them back).
    #[serde(skip)]
    pub takes_secrets: bool,
    /// The call keeps its `Secret` arguments in the vault: only vault values themselves (a
    /// derived value would show its length and digest in the vault's masks).
    #[serde(skip)]
    pub vaults_secrets: bool,
    /// The call may return internal `{"$secret": ...}` envelopes to be unwrapped into script
    /// `Secret` handles. Untrusted target/browser functions leave this `false` so arbitrary JSON
    /// containing `"$secret"` cannot forge `Secret` handles.
    #[serde(skip)]
    pub returns_secrets: bool,
}

impl FnDesc {
    pub fn new(name: impl Into<String>, effect: Effect) -> Self {
        Self {
            name: name.into(),
            params: Vec::new(),
            returns: "map",
            doc: "",
            example: "",
            idempotent: effect == Effect::Reads,
            effect,
            options: Vec::new(),
            destructive: false,
            escalations: Vec::new(),
            effect_fn: None,
            enums: Vec::new(),
            takes_secrets: false,
            vaults_secrets: false,
            returns_secrets: false,
        }
    }

    /// Declares that this call may emit internal `{"$secret": ...}` envelopes for scripts.
    #[must_use]
    pub fn returns_secrets(mut self) -> Self {
        self.returns_secrets = true;
        self
    }

    /// Declares that `Secret` arguments are sent or vaulted, never stored readable.
    #[must_use]
    pub fn takes_secrets(mut self) -> Self {
        self.takes_secrets = true;
        self
    }

    /// Declares that `Secret` arguments are kept in the vault (vault values only).
    #[must_use]
    pub fn vaults_secrets(mut self) -> Self {
        self.takes_secrets = true;
        self.vaults_secrets = true;
        self
    }

    /// Declares allowed string values for closed-enum parameter or option `name`.
    #[must_use]
    pub fn enum_values(mut self, name: &'static str, values: &'static [&'static str]) -> Self {
        self.enums.push((name, values));
        self
    }

    /// Computes a call's base effect from its arguments before escalations.
    #[must_use]
    pub fn dynamic_effect(mut self, f: fn(&Value) -> Effect) -> Self {
        self.effect_fn = Some(f);
        self
    }

    /// Raises the call's effect to `effect` when option `opt` is set.
    #[must_use]
    pub fn escalates(mut self, opt: &'static str, effect: Effect) -> Self {
        self.escalations.push((opt, effect));
        self
    }

    /// The effect of one call: the declared one, raised by every set escalating option.
    pub fn effect_of(&self, args: &Value) -> Effect {
        let base = self.effect_fn.map_or(self.effect, |f| f(args));
        let a = Args::new(&self.name, args);
        self.escalations
            .iter()
            .filter(|(k, _)| a.flag(k))
            .map(|(_, e)| *e)
            .fold(base, Effect::max)
    }

    /// Marks the function as deleting or overwriting state.
    #[must_use]
    pub fn destructive(mut self) -> Self {
        self.destructive = true;
        self
    }

    /// Marks the function as safe to repeat with the same arguments.
    #[must_use]
    pub fn idempotent(mut self) -> Self {
        self.idempotent = true;
        self
    }

    #[must_use]
    pub fn doc(mut self, doc: &'static str) -> Self {
        self.doc = doc;
        self
    }

    #[must_use]
    pub fn example(mut self, ex: &'static str) -> Self {
        self.example = ex;
        self
    }

    #[must_use]
    pub fn returns(mut self, ty: &'static str) -> Self {
        self.returns = ty;
        self
    }

    /// A required positional parameter.
    #[must_use]
    pub fn arg(mut self, name: &'static str, ty: &'static str, doc: &'static str) -> Self {
        self.params.push(Param {
            name,
            ty,
            doc,
            required: true,
            flatten: false,
        });
        self
    }

    /// An optional positional parameter.
    #[must_use]
    pub fn opt_arg(mut self, name: &'static str, ty: &'static str, doc: &'static str) -> Self {
        self.params.push(Param {
            name,
            ty,
            doc,
            required: false,
            flatten: false,
        });
        self
    }

    /// A trailing optional options map, flattened into the arguments.
    #[must_use]
    pub fn opts(mut self, keys: &[(&'static str, &'static str, &'static str)]) -> Self {
        self.params.push(Param {
            name: "opts",
            ty: "map",
            doc: "options",
            required: false,
            flatten: true,
        });
        self.options.extend_from_slice(keys);
        self
    }

    /// `history.ls(opts: map) -> map`.
    pub fn signature(&self) -> String {
        let params: Vec<String> = self
            .params
            .iter()
            .map(|p| {
                if p.required {
                    format!("{}: {}", p.name, p.ty)
                } else {
                    format!("{}?: {}", p.name, p.ty)
                }
            })
            .collect();
        format!("{}({}) -> {}", self.name, params.join(", "), self.returns)
    }

    /// Whether `k` is one of this function's parameters or options.
    pub fn declares(&self, k: &str) -> bool {
        self.type_of(k).is_some()
    }

    /// The declared type of argument `k` (a parameter or an option).
    pub fn type_of(&self, k: &str) -> Option<&'static str> {
        self.params
            .iter()
            .find(|p| !p.flatten && p.name == k)
            .map(|p| p.ty)
            .or_else(|| {
                self.options
                    .iter()
                    .find(|(o, _, _)| *o == k)
                    .map(|(_, t, _)| *t)
            })
    }

    /// Refuses an argument object with a key the function does not declare (with a "did you
    /// mean" hint), or a value that cannot be the declared type. Values stay lenient where the
    /// handlers coerce: numbers and booleans as strings, arrays as comma-separated strings, maps
    /// as JSON text.
    pub fn check_args(&self, args: &Value) -> Result<(), CallError> {
        let Some(map) = args.as_object() else {
            return Err(CallError::usage(format!(
                "{}: arguments must be a JSON object",
                self.name
            )));
        };
        for p in self.params.iter().filter(|p| !p.flatten && p.required) {
            if map.get(p.name).is_none_or(Value::is_null) {
                return Err(CallError::usage(format!(
                    "{}: missing required argument `{}`",
                    self.name, p.name
                ))
                .with_hint(format!(
                    "signature: {} (kage ref {})",
                    self.signature(),
                    self.name
                )));
            }
        }
        for (k, v) in map {
            let Some(ty) = self.type_of(k) else {
                let names = self
                    .params
                    .iter()
                    .filter(|p| !p.flatten)
                    .map(|p| p.name)
                    .chain(self.options.iter().map(|(o, _, _)| *o));
                let hint = match suggest(k, names) {
                    Some(s) => format!("did you mean `{s}`? signature: {}", self.signature()),
                    None => format!("signature: {} (kage ref {})", self.signature(), self.name),
                };
                let mut err = CallError::usage(format!("{}: unknown argument `{k}`", self.name))
                    .with_hint(hint);
                err.code = "unknown_argument".to_owned();
                return Err(err);
            };
            if !value_fits(ty, v) {
                return Err(CallError::usage(format!(
                    "{}: `{k}` must be {}, got {v}",
                    self.name,
                    type_phrase(ty)
                )));
            }
            // Numbers and booleans are read as their text by handlers: checked the same way.
            let text = match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            };
            if let Some((_, allowed)) = self.enums.iter().find(|(n, _)| *n == k.as_str())
                && let Some(s) = text.as_deref()
                && !s.is_empty()
                && !allowed.iter().any(|a| a.eq_ignore_ascii_case(s))
            {
                return Err(CallError::usage(format!(
                    "{}: `{k}` must be one of {}, got {s:?}",
                    self.name,
                    allowed.join(", ")
                )));
            }
        }
        Ok(())
    }

    /// `args` with every enum argument written as declared (a case-insensitive match takes the
    /// declared spelling), so handlers comparing exactly see what the check accepted.
    #[must_use]
    pub fn normalize_enums(&self, mut args: Value) -> Value {
        let Some(m) = args.as_object_mut() else {
            return args;
        };
        for (name, allowed) in &self.enums {
            let Some(v) = m.get_mut(*name) else {
                continue;
            };
            let text = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            if let Some(a) = allowed.iter().find(|a| a.eq_ignore_ascii_case(&text)) {
                *v = Value::String((*a).to_owned());
            }
        }
        args
    }

    /// A JSON Schema (draft 2020-12) of the argument object.
    pub fn json_schema(&self) -> Value {
        let mut props = Map::new();
        let mut required = Vec::new();
        let enum_for = |name: &str| {
            self.enums
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, vs)| *vs)
        };
        for p in self.params.iter().filter(|p| !p.flatten) {
            props.insert(p.name.to_owned(), schema_of(p.ty, p.doc, enum_for(p.name)));
            if p.required {
                required.push(Value::String(p.name.to_owned()));
            }
        }
        for (name, ty, doc) in &self.options {
            props.insert((*name).to_owned(), schema_of(ty, doc, enum_for(name)));
        }
        let mut s = Map::new();
        s.insert("type".to_owned(), Value::String("object".to_owned()));
        s.insert("properties".to_owned(), Value::Object(props));
        s.insert("required".to_owned(), Value::Array(required));
        s.insert("additionalProperties".to_owned(), Value::Bool(false));
        Value::Object(s)
    }

    /// Builds the argument object from positional values (the Rhai calling convention):
    /// the i-th value binds to the i-th parameter; a flattened map merges its keys.
    pub fn bind_positional(&self, values: Vec<Value>) -> Result<Value, CallError> {
        if values.len() > self.params.len() {
            return Err(CallError::usage(format!(
                "{} takes at most {} argument(s), got {}",
                self.name,
                self.params.len(),
                values.len()
            ))
            .with_hint(format!("signature: {}", self.signature())));
        }
        let mut obj = Map::new();
        for (p, v) in self.params.iter().zip(values) {
            if p.flatten {
                match v {
                    Value::Object(m) => obj.extend(m),
                    Value::Null => {}
                    other => {
                        return Err(CallError::usage(format!(
                            "{}: options must be a map, got {}",
                            self.name,
                            json_type_name(&other)
                        )));
                    }
                }
            } else {
                obj.insert(p.name.to_owned(), v);
            }
        }
        Ok(Value::Object(obj))
    }
}

/// A failed call: a stable code, a message, a hint and the CLI exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallError {
    pub code: String,
    pub message: String,
    pub hint: String,
    pub exit: u8,
}

impl CallError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, exit: u8) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint: String::new(),
            exit,
        }
    }

    /// Exit 1.
    pub fn runtime(message: impl Into<String>) -> Self {
        Self::new("runtime", message, 1)
    }

    /// Exit 2.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new("usage", message, 2)
    }

    /// Exit 3.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message, 3)
    }

    /// Exit 7.
    pub fn budget(message: impl Into<String>) -> Self {
        Self::new("budget", message, 7)
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CallError {}

/// A boxed `Send` future.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// A function handler over the call context `C`.
pub type Handler<C> = Arc<dyn Fn(C, Value) -> BoxFuture<Result<Value, CallError>> + Send + Sync>;

struct Entry<C> {
    desc: FnDesc,
    handler: Handler<C>,
}

/// Told about every finished [`Registry::call`]: the context, the function, its arguments,
/// the result and how long it took.
pub type CallObserver<C> =
    Arc<dyn Fn(&C, &FnDesc, &Value, &Result<Value, CallError>, std::time::Duration) + Send + Sync>;

/// Checked before every [`Registry::call`] handler runs (RPC, `exec`, script jobs).
pub type CallGuard<C> = Arc<dyn Fn(&C, &FnDesc, &Value) -> Result<(), CallError> + Send + Sync>;

/// Told the plaintexts (and their masks) of the secrets a script hands to a function that
/// sends them, so what that function records is masked like the vault values themselves.
/// An error stops the send.
pub type SecretHook<C> =
    Arc<dyn Fn(&C, &[(String, String)]) -> Result<(), CallError> + Send + Sync>;

/// Awaited before a checked call of the given effect runs when it returns a wait (a paused
/// job holds its sends here, whichever function sends).
pub type CallGate<C> =
    Arc<dyn Fn(&C, Effect) -> Option<BoxFuture<Result<(), CallError>>> + Send + Sync>;

/// Transforms a failed [`Registry::call`]'s error before it is returned (and observed), e.g.
/// masking vault plaintexts out of `message` and `hint`.
pub type ErrorHook<C> = Arc<dyn Fn(&C, CallError) -> CallError + Send + Sync>;

std::thread_local! {
    static CALL_CARRIES_SECRET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the [`Registry::call`] currently being dispatched from a Rhai script carries a
/// `Secret` argument. Handlers that move work onto another thread (e.g. `spawn_blocking`)
/// should read this synchronously before spawning.
pub fn call_carries_secret() -> bool {
    CALL_CARRIES_SECRET.get()
}

/// Runs `f` with [`call_carries_secret`] set to `carries`, restoring the prior value on exit.
pub fn with_secret_call<R>(carries: bool, f: impl FnOnce() -> R) -> R {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            CALL_CARRIES_SECRET.set(self.0);
        }
    }
    let _guard = Guard(CALL_CARRIES_SECRET.replace(carries));
    f()
}

/// Registered functions, by dotted name.
pub struct Registry<C> {
    fns: BTreeMap<String, Entry<C>>,
    observer: std::sync::OnceLock<CallObserver<C>>,
    guard: std::sync::OnceLock<CallGuard<C>>,
    gate: std::sync::OnceLock<CallGate<C>>,
    secrets: std::sync::OnceLock<SecretHook<C>>,
    error_hook: std::sync::OnceLock<ErrorHook<C>>,
}

impl<C> Default for Registry<C> {
    fn default() -> Self {
        Self {
            fns: BTreeMap::new(),
            observer: std::sync::OnceLock::new(),
            guard: std::sync::OnceLock::new(),
            gate: std::sync::OnceLock::new(),
            secrets: std::sync::OnceLock::new(),
            error_hook: std::sync::OnceLock::new(),
        }
    }
}

impl<C: Clone + Send + Sync + 'static> Registry<C> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `desc` with an async handler; a later registration of a name replaces it.
    pub fn register<F, Fut>(&mut self, desc: FnDesc, f: F)
    where
        F: Fn(C, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, CallError>> + Send + 'static,
    {
        let handler: Handler<C> = Arc::new(move |c, v| Box::pin(f(c, v)));
        self.fns.insert(desc.name.clone(), Entry { desc, handler });
    }

    pub fn get(&self, name: &str) -> Option<&FnDesc> {
        self.fns.get(name).map(|e| &e.desc)
    }

    /// Descriptors in name order.
    pub fn descs(&self) -> impl Iterator<Item = &FnDesc> {
        self.fns.values().map(|e| &e.desc)
    }

    /// The handler of `name`, or a not-found error with a "did you mean" hint.
    pub fn handler(&self, name: &str) -> Result<(&FnDesc, Handler<C>), CallError> {
        match self.fns.get(name) {
            Some(e) => Ok((&e.desc, Arc::clone(&e.handler))),
            None => {
                let mut err = CallError::not_found(format!("unknown function {name}"));
                err.code = "unknown_function".to_owned();
                if let Some(s) = self.suggest(name) {
                    err = err.with_hint(format!("did you mean `{s}`? (kage ref {s})"));
                } else {
                    err = err.with_hint("list functions with `kage ref --dump`");
                }
                Err(err)
            }
        }
    }

    /// Calls `name` with an argument object (`null` is `{}`), checked against its descriptor.
    pub async fn call(&self, cx: C, name: &str, args: Value) -> Result<Value, CallError> {
        let (desc, h) = match self.handler(name) {
            Ok(pair) => pair,
            Err(e) => return Err(self.map_error(&cx, e)),
        };
        let args = if args.is_null() {
            Value::Object(Map::new())
        } else {
            desc.normalize_enums(args)
        };
        let check = |cx: &C, args: &Value| -> Result<(), CallError> {
            if let Some(g) = self.guard.get() {
                g(cx, desc, args)?;
            }
            desc.check_args(args)
        };
        let wait = |cx: &C, args: &Value| self.gate.get().and_then(|g| g(cx, desc.effect_of(args)));
        let Some(o) = self.observer.get() else {
            let res = match check(&cx, &args) {
                Ok(()) => match wait(&cx, &args) {
                    Some(w) => match w.await {
                        Ok(()) => h(cx.clone(), args).await,
                        Err(e) => Err(e),
                    },
                    None => h(cx.clone(), args).await,
                },
                Err(e) => Err(e),
            };
            return res.map_err(|e| self.map_error(&cx, e));
        };
        let started = std::time::Instant::now();
        let res = match check(&cx, &args) {
            Ok(()) => match wait(&cx, &args) {
                Some(w) => match w.await {
                    Ok(()) => h(cx.clone(), args.clone()).await,
                    Err(e) => Err(e),
                },
                None => h(cx.clone(), args.clone()).await,
            },
            Err(e) => Err(e),
        };
        let res = res.map_err(|e| self.map_error(&cx, e));
        o(&cx, desc, &args, &res, started.elapsed());
        res
    }

    /// Installs the observer told about every call (once; later calls are ignored).
    pub fn observe(&self, f: CallObserver<C>) {
        let _ = self.observer.set(f);
    }

    /// Installs the guard checked before every call (once; later calls are ignored).
    pub fn guard(&self, f: CallGuard<C>) {
        let _ = self.guard.set(f);
    }

    /// Installs the gate awaited after the checks, before the handler (once; later calls are
    /// ignored).
    pub fn gate(&self, f: CallGate<C>) {
        let _ = self.gate.set(f);
    }

    /// Installs the hook told about secrets handed to a sending function (once).
    pub fn on_secrets(&self, f: SecretHook<C>) {
        let _ = self.secrets.set(f);
    }

    /// Installs the hook applied to every failed call before returning or observing (once).
    pub fn on_error(&self, f: ErrorHook<C>) {
        let _ = self.error_hook.set(f);
    }

    /// Transforms `e` through the installed [`on_error`](Self::on_error) hook, if any.
    pub fn map_error(&self, cx: &C, e: CallError) -> CallError {
        match self.error_hook.get() {
            Some(h) => h(cx, e),
            None => e,
        }
    }

    /// Tells the hook about `pairs` (plaintext, mask).
    pub fn remember_secrets(&self, cx: &C, pairs: &[(String, String)]) -> Result<(), CallError> {
        match self.secrets.get() {
            Some(h) => h(cx, pairs),
            None => Ok(()),
        }
    }

    /// The registered name closest to `name` (method part or whole name), when close enough.
    pub fn suggest(&self, name: &str) -> Option<String> {
        suggest(name, self.fns.keys().map(String::as_str))
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "map",
    }
}

/// Whether `v` can be an argument of declared type `ty` (as the handlers coerce it).
fn value_fits(ty: &str, v: &Value) -> bool {
    match (ty, v) {
        (_, Value::Null) => true,
        ("int", Value::Number(n)) => {
            n.as_i64().is_some() || n.as_f64().is_some_and(|f| f.fract() == 0.0)
        }
        ("int", Value::String(s)) => s.trim().is_empty() || s.trim().parse::<i64>().is_ok(),
        ("float", Value::Number(_)) => true,
        ("float", Value::String(s)) => s.trim().parse::<f64>().is_ok(),
        ("bool", Value::Bool(_) | Value::Number(_)) => true,
        ("bool", Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "1" | "true" | "false" | "yes" | "no" | "on" | "off"
        ),
        ("array", Value::Array(_) | Value::String(_)) => true,
        ("map", Value::Object(_) | Value::String(_)) => true,
        (
            "string" | "path" | "file_or_text",
            Value::String(_) | Value::Number(_) | Value::Bool(_),
        ) => true,
        ("int" | "float" | "bool" | "array" | "map" | "string" | "path" | "file_or_text", _) => {
            false
        }
        _ => true,
    }
}

fn type_phrase(ty: &str) -> &'static str {
    match ty {
        "int" => "an integer",
        "float" => "a number",
        "bool" => "a boolean",
        "array" => "an array (or a comma-separated string)",
        "map" => "a map",
        _ => "a string",
    }
}

fn schema_of(ty: &str, doc: &str, allowed: Option<&[&str]>) -> Value {
    let t = match ty {
        "int" => Some("integer"),
        "float" => Some("number"),
        "bool" => Some("boolean"),
        "array" => Some("array"),
        "map" => Some("object"),
        "string" | "path" | "file_or_text" => Some("string"),
        _ => None,
    };
    let mut m = Map::new();
    if let Some(t) = t {
        m.insert("type".to_owned(), Value::String(t.to_owned()));
        if t == "array" {
            m.insert("items".to_owned(), Value::Object(Map::new()));
        }
    }
    if let Some(vs) = allowed {
        m.insert(
            "enum".to_owned(),
            Value::Array(vs.iter().map(|s| Value::String((*s).to_owned())).collect()),
        );
    }
    if !doc.is_empty() {
        m.insert("description".to_owned(), Value::String(doc.to_owned()));
    }
    Value::Object(m)
}

/// The candidate closest to `name` by Damerau-Levenshtein distance (whole name first, then
/// the method part after the last `.`) when within a third of its length, or the shortest
/// candidate containing `name` (for names of at least 3 characters).
pub fn suggest<'a>(name: &str, candidates: impl Iterator<Item = &'a str>) -> Option<String> {
    fn method(s: &str) -> &str {
        s.rsplit('.').next().unwrap_or(s)
    }
    let q = name.to_ascii_lowercase();
    let qm = method(&q);
    let max_d = (q.len() / 3).max(2);
    let mut best: Option<((usize, u8), &str)> = None;
    let mut contains_best: Option<(usize, &str)> = None;
    for c in candidates {
        let cl = c.to_ascii_lowercase();
        let full_d = damerau_levenshtein(&q, &cl);
        let meth_d = damerau_levenshtein(qm, method(&cl)) + 1;
        let score = if full_d <= meth_d {
            (full_d, 0)
        } else {
            (meth_d, 1)
        };
        if best.is_none_or(|(bs, _)| score < bs) {
            best = Some((score, c));
        }
        if q.len() >= 3 && cl.contains(&q) {
            let len = cl.len();
            if contains_best.is_none_or(|(bl, _)| len < bl) {
                contains_best = Some((len, c));
            }
        }
    }
    if let Some(((d, _), c)) = best
        && d <= max_d
    {
        return Some(c.to_owned());
    }
    contains_best.map(|(_, c)| c.to_owned())
}

/// Optimal string alignment distance: insertions, deletions, substitutions and adjacent
/// transpositions each cost 1.
fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev2 = vec![0; b.len() + 1];
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for i in 0..a.len() {
        cur[0] = i + 1;
        for j in 0..b.len() {
            let cost = usize::from(a[i] != b[j]);
            let mut d = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
            if i > 0 && j > 0 && a[i] == b[j - 1] && a[i - 1] == b[j] {
                d = d.min(prev2[j - 1] + 1);
            }
            cur[j + 1] = d;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Typed access to an argument object, with usage errors naming the missing key.
#[derive(Debug, Clone, Copy)]
pub struct Args<'a> {
    pub func: &'a str,
    pub map: &'a Map<String, Value>,
}

static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

impl<'a> Args<'a> {
    pub fn new(func: &'a str, v: &'a Value) -> Self {
        Self {
            func,
            map: v.as_object().unwrap_or(&EMPTY),
        }
    }

    pub fn get(&self, k: &str) -> Option<&'a Value> {
        self.map.get(k).filter(|v| !v.is_null())
    }

    /// A string as given, `""` included (a body, a byte buffer, a field being cleared), or a
    /// number/boolean rendered as text; `None` when absent, null or not a scalar.
    pub fn text(&self, k: &str) -> Option<String> {
        match self.get(k)? {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// [`Self::text`], required.
    pub fn req_text(&self, k: &str) -> Result<String, CallError> {
        self.text(k)
            .ok_or_else(|| CallError::usage(format!("{}: missing argument `{k}`", self.func)))
    }

    /// A string, or a number rendered as one; `None` when absent or empty.
    pub fn str(&self, k: &str) -> Option<String> {
        self.text(k).filter(|s| !s.is_empty())
    }

    pub fn str_or(&self, k: &str, d: &str) -> String {
        self.str(k).unwrap_or_else(|| d.to_owned())
    }

    pub fn req_str(&self, k: &str) -> Result<String, CallError> {
        self.str(k)
            .ok_or_else(|| CallError::usage(format!("{}: missing argument `{k}`", self.func)))
    }

    pub fn i64(&self, k: &str) -> Result<Option<i64>, CallError> {
        match self.get(k) {
            None => Ok(None),
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .map(Some)
                .ok_or_else(|| self.bad(k, "an integer")),
            Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
            Some(Value::String(s)) => s
                .trim()
                .parse()
                .map(Some)
                .map_err(|_| self.bad(k, "an integer")),
            Some(_) => Err(self.bad(k, "an integer")),
        }
    }

    pub fn i64_or(&self, k: &str, d: i64) -> Result<i64, CallError> {
        Ok(self.i64(k)?.unwrap_or(d))
    }

    pub fn bool(&self, k: &str) -> Result<bool, CallError> {
        match self.get(k) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(Value::Number(n)) => Ok(n
                .as_i64()
                .map(|i| i != 0)
                .or_else(|| n.as_u64().map(|u| u != 0))
                .or_else(|| n.as_f64().map(|f| f != 0.0 && !f.is_nan()))
                .unwrap_or(false)),
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "" | "0" | "false" | "no" | "off" => Ok(false),
                "1" | "true" | "yes" | "on" => Ok(true),
                _ => Err(self.bad(k, "a boolean")),
            },
            Some(_) => Err(self.bad(k, "a boolean")),
        }
    }

    /// Like [`Self::bool`] for guards: absent is `false`, an unparsable value is `true` (fails
    /// closed).
    pub fn flag(&self, k: &str) -> bool {
        self.bool(k).unwrap_or(true)
    }

    /// A list of strings: an array, or one comma-separated string.
    pub fn strings(&self, k: &str) -> Vec<String> {
        match self.get(k) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .collect(),
            Some(Value::String(s)) => s
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        }
    }

    fn bad(&self, k: &str, want: &str) -> CallError {
        CallError::usage(format!("{}: `{k}` must be {want}", self.func))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn effect_of_raises_on_set_options() {
        let d = FnDesc::new("x", Effect::Reads)
            .opts(&[("reveal", "bool", ""), ("balance", "bool", "")])
            .escalates("reveal", Effect::Mutates)
            .escalates("balance", Effect::Sends);
        assert_eq!(d.effect_of(&json!({})), Effect::Reads);
        assert_eq!(d.effect_of(&json!({"reveal": false})), Effect::Reads);
        assert_eq!(d.effect_of(&json!({"reveal": true})), Effect::Mutates);
        assert_eq!(d.effect_of(&json!({"reveal": "bogus"})), Effect::Mutates);
        assert_eq!(
            d.effect_of(&json!({"reveal": true, "balance": 1})),
            Effect::Sends
        );
    }

    #[tokio::test]
    async fn enums_check_scalars_and_reach_handlers_as_declared() {
        let mut r: Registry<()> = Registry::new();
        r.register(
            FnDesc::new("ws.send", Effect::Sends)
                .opts(&[("to", "string", "server or client")])
                .enum_values("to", &["server", "client"]),
            |(), v| async move { Ok(v) },
        );
        for bad in [json!(123), json!(true), json!("browser")] {
            let err = r.call((), "ws.send", json!({"to": bad})).await.unwrap_err();
            assert!(
                err.message.contains("must be one of"),
                "{bad}: {}",
                err.message
            );
        }
        let v = r
            .call((), "ws.send", json!({"to": "SERVER"}))
            .await
            .unwrap();
        assert_eq!(v["to"], json!("server"));
        let v = r.call((), "ws.send", json!({"to": ""})).await.unwrap();
        assert_eq!(v["to"], json!(""), "empty is absent: the handler's default");
    }

    fn reg() -> Registry<()> {
        let mut r = Registry::new();
        r.register(
            FnDesc::new("history.ls", Effect::Reads)
                .doc("List exchanges.")
                .opts(&[("host", "string", "host substring")]),
            |(), v| async move { Ok(v) },
        );
        r.register(
            FnDesc::new("history.get", Effect::Reads).arg("id", "string", "exchange id"),
            |(), v| async move { Ok(v) },
        );
        r
    }

    #[test]
    fn flag_fails_closed() {
        let v = json!({"a": "yes", "b": "bogus", "c": false});
        let a = Args::new("f", &v);
        assert!(a.flag("a"));
        assert!(a.flag("b"), "an unparsable value counts as set");
        assert!(!a.flag("c"));
        assert!(!a.flag("absent"));
    }

    #[tokio::test]
    async fn call_and_did_you_mean() {
        let r = reg();
        assert_eq!(
            r.call((), "history.ls", json!({"host": "a"}))
                .await
                .unwrap(),
            json!({"host": "a"})
        );
        let err = r.call((), "history.lst", Value::Null).await.unwrap_err();
        assert_eq!(err.exit, 3);
        assert!(err.hint.contains("history.ls"), "{}", err.hint);
        let err = r.call((), "histroy.get", Value::Null).await.unwrap_err();
        assert!(err.hint.contains("history.get"), "{}", err.hint);
    }

    #[tokio::test]
    async fn unknown_keys_and_bad_types_are_refused() {
        let mut r = reg();
        r.register(
            FnDesc::new("http.send", Effect::Sends).opts(&[
                ("persona", "string", "send as"),
                ("timeout", "int", "seconds"),
                ("hooks", "bool", ""),
                ("set_header", "array", ""),
            ]),
            |(), v| async move { Ok(v) },
        );
        let err = r
            .call((), "http.send", json!({"perona": "bob"}))
            .await
            .unwrap_err();
        assert_eq!((err.exit, err.code.as_str()), (2, "unknown_argument"));
        assert!(err.hint.contains("`persona`"), "{}", err.hint);
        let err = r
            .call((), "http.send", json!({"timeout": "soon"}))
            .await
            .unwrap_err();
        assert!(err.message.contains("an integer"), "{}", err.message);
        assert!(
            r.call((), "http.send", json!({"hooks": {"x": 1}}))
                .await
                .is_err()
        );
        // Lenient forms the handlers coerce stay accepted.
        let ok = json!({"timeout": "30", "hooks": "yes", "set_header": "A: 1", "persona": 7});
        assert_eq!(r.call((), "http.send", ok.clone()).await.unwrap(), ok);

        let s = r.get("http.send").unwrap().json_schema();
        assert_eq!(s["additionalProperties"], json!(false));
        assert_eq!(s["properties"]["timeout"]["type"], "integer");
        assert_eq!(s["properties"]["set_header"]["items"], json!({}));
        assert_eq!(
            r.get("history.get").unwrap().json_schema()["required"],
            json!(["id"])
        );
        // Required params are enforced in check_args.
        let miss = r.call((), "history.get", json!({})).await.unwrap_err();
        assert!(
            miss.message.contains("missing required argument `id`"),
            "{}",
            miss.message
        );
        // Closed enum values are emitted in schema and enforced in check_args.
        r.register(
            FnDesc::new("demo.op", Effect::Reads)
                .arg("mode", "string", "mode")
                .enum_values("mode", &["fast", "slow"]),
            |(), v| async move { Ok(v) },
        );
        let ds = r.get("demo.op").unwrap().json_schema();
        assert_eq!(ds["properties"]["mode"]["enum"], json!(["fast", "slow"]));
        assert!(r.call((), "demo.op", json!({"mode": "fast"})).await.is_ok());
        assert!(
            r.call((), "demo.op", json!({"mode": "invalid"}))
                .await
                .is_err()
        );
    }

    #[test]
    fn positional_binding_flattens_options() {
        let r = reg();
        let d = r.get("history.ls").unwrap();
        assert_eq!(
            d.bind_positional(vec![json!({"host": "x", "limit": 3})])
                .unwrap(),
            json!({"host": "x", "limit": 3})
        );
        let g = r.get("history.get").unwrap();
        assert_eq!(
            g.bind_positional(vec![json!("1-2")]).unwrap(),
            json!({"id": "1-2"})
        );
        assert_eq!(
            g.bind_positional(vec![json!(1), json!(2)])
                .unwrap_err()
                .exit,
            2
        );
        assert_eq!(d.signature(), "history.ls(opts?: map) -> map");
    }

    #[test]
    fn args_coerce() {
        let v = json!({"n": "5", "b": "yes", "l": "a, b", "s": 3});
        let a = Args::new("f", &v);
        assert_eq!(a.i64("n").unwrap(), Some(5));
        assert!(a.bool("b").unwrap());
        assert_eq!(a.strings("l"), ["a", "b"]);
        assert_eq!(a.str("s").as_deref(), Some("3"));
        assert!(a.req_str("missing").is_err());
    }

    #[test]
    fn args_text_keeps_empty_strings() {
        let v = json!({"e": "", "n": 3, "z": null, "o": {}});
        let a = Args::new("f", &v);
        assert_eq!(a.text("e").as_deref(), Some(""));
        assert_eq!(a.str("e"), None);
        assert_eq!(a.text("n").as_deref(), Some("3"));
        assert_eq!(a.text("z"), None);
        assert_eq!(a.text("o"), None);
        assert_eq!(a.req_text("e").unwrap(), "");
        assert_eq!(
            a.req_text("missing").unwrap_err().message,
            "f: missing argument `missing`"
        );
    }

    #[test]
    fn args_bool_and_flag_handle_float_and_u64_numbers() {
        let v = json!({
            "one_f": 1.0,
            "frac_f": 0.5,
            "neg_f": -1.5,
            "zero_f": 0.0,
            "neg_zero_f": -0.0,
            "one_i": 1,
            "neg_i": -1,
            "zero_i": 0,
            "big_u": u64::MAX,
        });
        let a = Args::new("f", &v);
        for truthy in ["one_f", "frac_f", "neg_f", "one_i", "neg_i", "big_u"] {
            assert!(a.bool(truthy).unwrap(), "bool({truthy}) should be true");
            assert!(a.flag(truthy), "flag({truthy}) should be true");
        }
        for falsy in ["zero_f", "neg_zero_f", "zero_i"] {
            assert!(!a.bool(falsy).unwrap(), "bool({falsy}) should be false");
            assert!(!a.flag(falsy), "flag({falsy}) should be false");
        }

        // Effect escalation also respects float booleans via Args::flag.
        let d = FnDesc::new("x", Effect::Reads)
            .opts(&[("reveal", "bool", "")])
            .escalates("reveal", Effect::Mutates);
        assert_eq!(d.effect_of(&json!({"reveal": 1.0})), Effect::Mutates);
        assert_eq!(d.effect_of(&json!({"reveal": 0.0})), Effect::Reads);
    }

    #[test]
    fn bind_positional_reports_type_name_not_value() {
        let r = reg();
        let d = r.get("history.ls").unwrap();
        for (val, ty) in [
            (json!("s3cr3t_token"), "string"),
            (json!(42), "number"),
            (json!(true), "bool"),
            (json!([1, 2]), "array"),
        ] {
            let err = d.bind_positional(vec![val]).unwrap_err();
            assert_eq!(
                err.message,
                format!("history.ls: options must be a map, got {ty}")
            );
            assert!(!err.message.contains("s3cr3t_token"), "{}", err.message);
        }
    }

    #[tokio::test]
    async fn on_error_hook_transforms_all_error_paths_before_observer() {
        use std::sync::Mutex;

        let mut r: Registry<()> = Registry::new();
        r.register(
            FnDesc::new("demo.fail", Effect::Sends)
                .arg("mode", "string", "mode")
                .enum_values("mode", &["ok"]),
            |(), _| async {
                Err(CallError::runtime("boom TOPSECRET").with_hint("try without TOPSECRET"))
            },
        );
        r.register(FnDesc::new("demo.gated", Effect::Sends), |(), _| async {
            Ok(json!({}))
        });
        r.guard(Arc::new(|(), desc, args| {
            if args.get("mode").and_then(Value::as_str) == Some("guard_fail") {
                return Err(CallError::usage(format!(
                    "{}: blocked TOPSECRET",
                    desc.name
                )));
            }
            Ok(())
        }));
        r.gate(Arc::new(|(), eff| {
            if eff == Effect::Sends {
                Some(Box::pin(async {
                    Err(CallError::runtime("gate TOPSECRET"))
                }))
            } else {
                None
            }
        }));
        r.on_error(Arc::new(|(), mut e| {
            e.message = e.message.replace("TOPSECRET", "<masked>");
            e.hint = e.hint.replace("TOPSECRET", "<masked>");
            e
        }));
        let observed: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let obs = Arc::clone(&observed);
        r.observe(Arc::new(move |(), _d, _a, res, _dur| {
            if let Err(e) = res {
                obs.lock().unwrap().push(e.message.clone());
            }
        }));

        // Unknown function name containing secret
        let e1 = r
            .call((), "no_such_TOPSECRET", json!({}))
            .await
            .unwrap_err();
        assert!(!e1.message.contains("TOPSECRET"), "{}", e1.message);
        assert!(e1.message.contains("<masked>"), "{}", e1.message);

        // check_args enum error quoting secret
        let e2 = r
            .call((), "demo.fail", json!({"mode": "TOPSECRET"}))
            .await
            .unwrap_err();
        assert!(!e2.message.contains("TOPSECRET"), "{}", e2.message);
        assert!(e2.message.contains("<masked>"), "{}", e2.message);

        // guard error
        let e3 = r
            .call((), "demo.fail", json!({"mode": "guard_fail"}))
            .await
            .unwrap_err();
        assert!(!e3.message.contains("TOPSECRET"), "{}", e3.message);
        assert!(e3.message.contains("<masked>"), "{}", e3.message);

        // gate error
        let e4 = r.call((), "demo.gated", json!({})).await.unwrap_err();
        assert!(!e4.message.contains("TOPSECRET"), "{}", e4.message);
        assert!(e4.message.contains("<masked>"), "{}", e4.message);

        // handler error (without gate blocking)
        let mut r2: Registry<()> = Registry::new();
        r2.register(FnDesc::new("demo.err", Effect::Reads), |(), _| async {
            Err(CallError::runtime("boom TOPSECRET").with_hint("hint TOPSECRET"))
        });
        r2.on_error(Arc::new(|(), mut e| {
            e.message = e.message.replace("TOPSECRET", "<masked>");
            e.hint = e.hint.replace("TOPSECRET", "<masked>");
            e
        }));
        let e5 = r2.call((), "demo.err", json!({})).await.unwrap_err();
        assert_eq!(e5.message, "boom <masked>");
        assert_eq!(e5.hint, "hint <masked>");

        // Observer never received an unmasked secret.
        let seen = observed.lock().unwrap();
        assert!(!seen.is_empty());
        for msg in seen.iter() {
            assert!(!msg.contains("TOPSECRET"), "observer leaked: {msg}");
        }
    }

    #[test]
    fn with_secret_call_scopes_and_restores_on_unwind() {
        assert!(!call_carries_secret());
        with_secret_call(true, || {
            assert!(call_carries_secret());
            with_secret_call(false, || {
                assert!(!call_carries_secret());
            });
            assert!(call_carries_secret());
        });
        assert!(!call_carries_secret());

        let res = std::panic::catch_unwind(|| {
            with_secret_call(true, || {
                assert!(call_carries_secret());
                panic!("boom");
            });
        });
        assert!(res.is_err());
        assert!(!call_carries_secret());
    }

    #[test]
    fn suggest_handles_transpositions_namespaces_and_substrings() {
        assert_eq!(
            suggest("lst", ["net", "ws", "ls", "show"].into_iter()).as_deref(),
            Some("ls")
        );
        assert_eq!(
            suggest("shwo", ["net", "ls", "send", "show"].into_iter()).as_deref(),
            Some("show")
        );
        assert_eq!(
            suggest(
                "history.lss",
                ["account.ls", "browser.ls", "history.ls"].into_iter()
            )
            .as_deref(),
            Some("history.ls")
        );
        assert_eq!(
            suggest("histroy.lss", ["account.ls", "history.ls"].into_iter()).as_deref(),
            Some("history.ls")
        );
        assert_eq!(
            suggest(
                "header",
                ["from", "url", "set-header", "del-header"].into_iter()
            )
            .as_deref(),
            Some("set-header")
        );
        assert_eq!(suggest("zzz", ["from", "url", "host"].into_iter()), None);
    }
}

//! The function registry: descriptors plus JSON handlers, free of Rhai.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Map, Value};

/// What calling a function does; read-only sessions (project links) may only run `Reads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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
}

impl FnDesc {
    pub fn new(name: impl Into<String>, effect: Effect) -> Self {
        Self {
            name: name.into(),
            params: Vec::new(),
            returns: "map",
            doc: "",
            example: "",
            effect,
            options: Vec::new(),
        }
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
                            "{}: options must be a map, got {other}",
                            self.name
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

/// Registered functions, by dotted name.
pub struct Registry<C> {
    fns: BTreeMap<String, Entry<C>>,
}

impl<C> Default for Registry<C> {
    fn default() -> Self {
        Self {
            fns: BTreeMap::new(),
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

    /// Calls `name` with an argument object (`null` is `{}`).
    pub async fn call(&self, cx: C, name: &str, args: Value) -> Result<Value, CallError> {
        let (_, h) = self.handler(name)?;
        let args = if args.is_null() {
            Value::Object(Map::new())
        } else {
            args
        };
        if !args.is_object() {
            return Err(CallError::usage(format!(
                "{name}: arguments must be a JSON object"
            )));
        }
        h(cx, args).await
    }

    /// The registered name closest to `name` (method part or whole name), when close enough.
    pub fn suggest(&self, name: &str) -> Option<String> {
        suggest(name, self.fns.keys().map(String::as_str))
    }
}

/// The candidate closest to `name` by edit distance (whole name, or the method part after
/// the last `.`), when within a third of its length.
pub fn suggest<'a>(name: &str, candidates: impl Iterator<Item = &'a str>) -> Option<String> {
    fn method(s: &str) -> &str {
        s.rsplit('.').next().unwrap_or(s)
    }
    let mut best: Option<(usize, &str)> = None;
    for c in candidates {
        let d = levenshtein(name, c).min(levenshtein(method(name), method(c)) + 1);
        if best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, c));
        }
    }
    let (d, c) = best?;
    (d <= (name.len() / 3).max(2)).then(|| c.to_owned())
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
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

    /// A string, or a number rendered as one; `None` when absent or empty.
    pub fn str(&self, k: &str) -> Option<String> {
        match self.get(k)? {
            Value::String(s) if s.is_empty() => None,
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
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
            Some(Value::Number(n)) => Ok(n.as_i64().unwrap_or(0) != 0),
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "" | "0" | "false" | "no" | "off" => Ok(false),
                "1" | "true" | "yes" | "on" => Ok(true),
                _ => Err(self.bad(k, "a boolean")),
            },
            Some(_) => Err(self.bad(k, "a boolean")),
        }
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
}

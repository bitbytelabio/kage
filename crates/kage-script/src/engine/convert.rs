//! Rhai values ↔ JSON, including kage's custom types.

use rhai::{Array, Dynamic, Map as RMap};
use serde_json::{Map, Number, Value};

use super::types::{Exchange, Message, Namespace, Request, Secret};

/// What a conversion to JSON is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// A function argument: secrets pass in plaintext (the function uses them).
    Arg,
    /// Script output: secrets stay masked.
    Output,
}

pub(crate) fn to_json(d: &Dynamic, mode: Mode) -> Value {
    if d.is_unit() {
        return Value::Null;
    }
    if let Ok(b) = d.as_bool() {
        return Value::Bool(b);
    }
    if let Ok(i) = d.as_int() {
        return Value::Number(i.into());
    }
    if let Ok(f) = d.as_float() {
        return Number::from_f64(f).map_or(Value::Null, Value::Number);
    }
    if let Ok(c) = d.as_char() {
        return Value::String(c.to_string());
    }
    if d.is_string() {
        return Value::String(d.clone().into_string().unwrap_or_default());
    }
    if d.is_array() {
        let a = d
            .read_lock::<Array>()
            .map(|a| a.clone())
            .unwrap_or_default();
        return Value::Array(a.iter().map(|x| to_json(x, mode)).collect());
    }
    if d.is_map() {
        let m = d.read_lock::<RMap>().map(|m| m.clone()).unwrap_or_default();
        return Value::Object(
            m.iter()
                .map(|(k, v)| (k.to_string(), to_json(v, mode)))
                .collect(),
        );
    }
    if d.is_blob() {
        let b = d.clone().into_blob().unwrap_or_default();
        return Value::String(String::from_utf8_lossy(&b).into_owned());
    }
    if let Some(x) = d.clone().try_cast::<Exchange>() {
        return Value::Object(x.0);
    }
    if let Some(x) = d.clone().try_cast::<Message>() {
        return Value::Object(x.0);
    }
    if let Some(x) = d.clone().try_cast::<Request>() {
        return match mode {
            Mode::Arg => x.to_json(),
            Mode::Output => x.to_json_masked(),
        };
    }
    if let Some(x) = d.clone().try_cast::<Secret>() {
        return match mode {
            Mode::Arg => Value::String(x.value),
            Mode::Output => Value::String(x.masked),
        };
    }
    if let Some(x) = d.clone().try_cast::<Namespace>() {
        return Value::String(x.0.to_string());
    }
    Value::String(d.to_string())
}

/// Whether `m` is an internal `$secret` envelope (`{"$secret": {…}}` with no sibling keys).
pub(crate) fn is_secret_envelope(m: &Map<String, Value>) -> bool {
    m.len() == 1 && m.get("$secret").is_some_and(Value::is_object)
}

/// JSON to Rhai; objects of the form `{"$secret": {masked, value, ref}}` become [`Secret`]s.
pub(crate) fn from_json(v: Value) -> Dynamic {
    match v {
        Value::Null => Dynamic::UNIT,
        Value::Bool(b) => b.into(),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.into(),
            None => n.as_f64().unwrap_or(0.0).into(),
        },
        Value::String(s) => s.into(),
        Value::Array(a) => Dynamic::from_array(a.into_iter().map(from_json).collect()),
        Value::Object(mut m) => {
            if is_secret_envelope(&m)
                && let Some(Value::Object(s)) = m.remove("$secret")
            {
                return Dynamic::from(Secret::from_json(&s));
            }
            let mut out = RMap::new();
            for (k, v) in m {
                out.insert(k.into(), from_json(v));
            }
            Dynamic::from_map(out)
        }
    }
}

/// JSON to Rhai without `$secret` sentinel decoding (for untrusted target and browser data).
pub(crate) fn from_json_plain(v: Value) -> Dynamic {
    match v {
        Value::Null => Dynamic::UNIT,
        Value::Bool(b) => b.into(),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.into(),
            None => n.as_f64().unwrap_or(0.0).into(),
        },
        Value::String(s) => s.into(),
        Value::Array(a) => Dynamic::from_array(a.into_iter().map(from_json_plain).collect()),
        Value::Object(m) => {
            let mut out = RMap::new();
            for (k, v) in m {
                out.insert(k.into(), from_json_plain(v));
            }
            Dynamic::from_map(out)
        }
    }
}

/// `v` as one derived [`Secret`]: the result of a function given a secret is as secret as its
/// input, numbers, structure and length included (statistics of a secret, or the size of a
/// compression of secret + guess, spell it out). A string result is the Secret's text, any
/// other the JSON text; a field reads out of it as a Secret (`s["data"]`, `s.data`).
pub(crate) fn taint_json(v: Value) -> Value {
    match v {
        Value::Object(m) if is_secret_envelope(&m) => Value::Object(m),
        Value::String(s) => derived(s),
        other => derived(other.to_string()),
    }
}

/// A derived secret's JSON form. No length: the length of a transform (a compression of
/// secret + guess) spells its input out.
pub(crate) fn derived(text: String) -> Value {
    serde_json::json!({"$secret": {"masked": "‹derived›", "value": text, "ref": ""}})
}

/// Wraps a function result by its declared return type. Only functions opted in via
/// `returns_secrets` unwrap `{"$secret": ...}` envelopes into [`Secret`] handles; all other
/// JSON values use [`from_json_plain`] so untrusted target/browser JSON cannot forge `Secret`s.
pub(crate) fn wrap_ret(returns: &str, returns_secrets: bool, v: Value) -> Dynamic {
    let decode = if returns_secrets {
        from_json
    } else {
        from_json_plain
    };
    match (returns, v) {
        ("Exchange", Value::Object(m)) => Dynamic::from(Exchange(m)),
        ("Message", Value::Object(m)) => Dynamic::from(Message(m)),
        ("Profile", Value::Object(m)) => Dynamic::from(super::types::Profile(
            m.get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        )),
        ("Request", Value::Object(m)) => Dynamic::from(Request::from_json(&m)),
        ("[Exchange]", Value::Array(a)) => {
            Dynamic::from_array(a.into_iter().map(exchange_or_plain).collect())
        }
        ("Page", Value::Object(mut m)) => {
            let items = match m.remove("items") {
                Some(Value::Array(a)) => {
                    Dynamic::from_array(a.into_iter().map(exchange_or_plain).collect())
                }
                Some(other) => decode(other),
                None => Dynamic::from_array(Vec::new()),
            };
            let mut out = RMap::new();
            out.insert("items".into(), items);
            for (k, v) in m {
                out.insert(k.into(), decode(v));
            }
            Dynamic::from_map(out)
        }
        (_, v) => decode(v),
    }
}

fn exchange_or_plain(v: Value) -> Dynamic {
    match v {
        Value::Object(m) if m.contains_key("id") => Dynamic::from(Exchange(m)),
        other => from_json_plain(other),
    }
}

/// A JSON object from a Rhai map (for typed constructors).
pub(crate) fn map_to_json(m: &RMap, mode: Mode) -> Map<String, Value> {
    m.iter()
        .map(|(k, v)| (k.to_string(), to_json(v, mode)))
        .collect()
}

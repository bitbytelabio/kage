//! The recipe codecs of hook scripts (`bake`, `unbake`, `smart_decode`) for Rust callers, and
//! the pieces a recipe editor needs: helper labels and menu groups, step arguments from typed
//! text or fields, saved recipes, and the bytes of a codec result.

use std::borrow::Cow;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use base64::Engine as _;
use rhai::{AST, CallFnOptions, Dynamic, Scope};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bake::{SMART_MAX_LAYERS, peel};
use crate::engine::{BudgetGuard, ENGINE, MAX_DATA_BYTES, Tripped};

/// Wall-clock budget of one [`run_recipe`].
const RECIPE_DEADLINE: Duration = Duration::from_secs(2);

static RECIPE_AST: LazyLock<AST> = LazyLock::new(|| {
    ENGINE
        .compile("fn fwd(d, r) { bake(d, r) } fn rev(d, r) { unbake(d, r) }")
        .expect("valid recipe wrapper")
        .clone_functions_only()
});

/// Peels encoding layers off `data` (at most 8) and returns the decoded bytes with the recipe
/// steps used, outermost first.
pub fn smart_decode(data: &[u8]) -> (Vec<u8>, Vec<&'static str>) {
    let mut bytes = data.to_vec();
    let mut recipe = Vec::new();
    for _ in 0..SMART_MAX_LAYERS {
        let Some((step, out)) = peel(&bytes) else {
            break;
        };
        recipe.push(step);
        bytes = out;
    }
    (bytes, recipe)
}

/// A helper a recipe may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipeOp {
    pub name: &'static str,
    /// Position of the data among the parameters (0 unless a key, pattern or IV comes first).
    pub data_arg: usize,
    /// `(name, kind)` in call order; kind is `bytes`, `string`, `int`, `bool` or `map`.
    pub params: &'static [(&'static str, &'static str)],
    /// The fewest arguments it takes (trailing parameters past it are optional).
    pub min_args: usize,
}

/// Every helper a recipe may name.
pub fn recipe_ops() -> Vec<RecipeOp> {
    crate::bake::RECIPE_OPS
        .iter()
        .map(|&(name, params)| RecipeOp {
            name,
            data_arg: crate::bake::data_arg(name),
            params,
            min_args: crate::bake::MIN_ARGS
                .iter()
                .find(|(n, _)| *n == name)
                .map_or(params.len(), |&(_, k)| k),
        })
        .collect()
}

/// Friendly names of common recipe helpers; other helpers show their own name.
pub const RECIPE_LABELS: &[(&str, &str)] = &[
    ("base64_decode", "Base64 decode"),
    ("base64url_decode", "Base64URL decode"),
    ("url_decode", "URL decode"),
    ("html_decode", "HTML decode"),
    ("hex_decode", "Hex decode"),
    ("base32_decode", "Base32 decode"),
    ("unicode_unescape", "Unicode unescape"),
    ("gzip_decompress", "Gzip decompress"),
    ("zlib_decompress", "Zlib decompress"),
    ("brotli_decompress", "Brotli decompress"),
    ("jwt_decode", "JWT decode"),
    ("rot13", "ROT13"),
    ("base64_encode", "Base64 encode"),
    ("base64url_encode", "Base64URL encode"),
    ("url_encode", "URL encode"),
    ("url_encode_all", "URL encode (all characters)"),
    ("html_encode", "HTML encode"),
    ("hex_encode", "Hex encode"),
    ("base32_encode", "Base32 encode"),
    ("unicode_escape", "Unicode escape"),
    ("gzip_compress", "Gzip compress"),
    ("md5_hex", "MD5"),
    ("sha1_hex", "SHA-1"),
    ("sha256_hex", "SHA-256"),
    ("sha512_hex", "SHA-512"),
];

/// Operation menu groups, checked in order: a helper goes to the first that claims it.
pub const RECIPE_GROUPS: [&str; 7] = [
    "Decode", "Encode", "Hash", "Crypto", "Compress", "Regex", "Other",
];

fn friendly_label(name: &str) -> Option<&'static str> {
    RECIPE_LABELS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|&(_, l)| l)
}

/// The menu label of recipe helper `name`: its [`RECIPE_LABELS`] name, else `name`.
pub fn recipe_label(name: &str) -> String {
    friendly_label(name).map_or_else(|| name.to_owned(), str::to_owned)
}

/// The menu group of recipe helper `name` (an index into [`RECIPE_GROUPS`]).
pub fn recipe_group(name: &str) -> usize {
    let any = |words: &[&str]| words.iter().any(|w| name.contains(w));
    if any(&["md5", "sha", "hash", "hmac", "hkdf"]) {
        2
    } else if any(&[
        "encrypt", "decrypt", "sign", "verify", "aes", "des", "rc4", "xor", "chacha", "rsa",
        "ecdsa", "ed25519", "jwt",
    ]) {
        3
    } else if any(&["compress"]) {
        4
    } else if name.ends_with("_decode")
        || name.ends_with("_unescape")
        || name.ends_with("_parse")
        || name == "as_string"
    {
        0
    } else if name.ends_with("_encode") || name.ends_with("_escape") || name == "to_blob" {
        1
    } else if name.starts_with("regex_") {
        5
    } else {
        6
    }
}

impl RecipeOp {
    /// The menu label: see [`recipe_label`].
    pub fn label(&self) -> &'static str {
        friendly_label(self.name).unwrap_or(self.name)
    }

    /// The menu group, an index into [`RECIPE_GROUPS`]: see [`recipe_group`].
    pub fn group(&self) -> usize {
        recipe_group(self.name)
    }
}

/// A step's arguments as typed: a JSON array, else comma-separated strings.
pub fn step_args(text: &str) -> Result<Vec<Value>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if text.starts_with('[') {
        return match serde_json::from_str::<Value>(text) {
            Ok(Value::Array(a)) => Ok(a),
            _ => Err("Args: a JSON array, or comma-separated values".into()),
        };
    }
    Ok(text
        .split(',')
        .map(|s| Value::String(s.trim().to_owned()))
        .collect())
}

/// A step parameter's value from its field: text for bytes and strings, a number, a switch,
/// or JSON for a map; `kind` is a [`RecipeOp::params`] kind. `None`: an optional field left
/// empty, or a blank `int`/`map`. A `required` text field may be empty or whitespace (AEAD
/// AAD, HKDF salt/info, a regex replacement).
pub fn param_value(
    kind: &str,
    text: &str,
    on: bool,
    required: bool,
) -> Result<Option<Value>, String> {
    match kind {
        "bool" => Ok(Some(Value::Bool(on))),
        "int" if text.trim().is_empty() => Ok(None),
        "int" => text
            .trim()
            .parse::<i64>()
            .map(|n| Some(Value::from(n)))
            .map_err(|_| format!("{text:?} is not a whole number")),
        "map" if text.trim().is_empty() => Ok(None),
        "map" => serde_json::from_str::<Value>(text)
            .ok()
            .filter(Value::is_object)
            .map(Some)
            .ok_or_else(|| "a map is a JSON object: {\"k\": \"v\"}".to_owned()),
        _ if !required && text.is_empty() => Ok(None),
        _ => Ok(Some(Value::String(text.to_owned()))),
    }
}

/// A step's arguments from its fields `(name, kind, text, on)` in parameter order (see
/// [`param_value`]), stopping at the first optional field left empty; the first `required`
/// must be filled.
pub fn form_args(
    fields: &[(String, String, String, bool)],
    required: usize,
) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for (i, (name, kind, text, on)) in fields.iter().enumerate() {
        match param_value(kind, text, *on, i < required).map_err(|e| format!("{name}: {e}"))? {
            Some(v) => out.push(v),
            None if i < required => return Err(format!("Fill {name}.")),
            None => break,
        }
    }
    Ok(out)
}

/// A saved recipe: a name and its steps in order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Recipe {
    /// The operator's name for it.
    pub name: String,
    /// The steps, first applied first.
    pub steps: Vec<RecipeStep>,
}

/// One step of a [`Recipe`]: a helper and its arguments besides the data.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RecipeStep {
    /// The helper name (a [`RecipeOp::name`]).
    pub op: String,
    /// The arguments, in [`RecipeOp::params`] order without the data.
    #[serde(default)]
    pub args: Vec<Value>,
}

impl RecipeStep {
    /// The step as a recipe element ([`run_recipe`], `codec.bake`) takes it: a name, or
    /// `[name, args…]`.
    pub fn bake(&self) -> Value {
        if self.args.is_empty() {
            Value::String(self.op.clone())
        } else {
            let mut s = vec![Value::String(self.op.clone())];
            s.extend(self.args.iter().cloned());
            Value::Array(s)
        }
    }

    /// The step a recipe element (a name, or `[name, args…]`) describes; `None` for any other
    /// value.
    pub fn of(step: &Value) -> Option<Self> {
        match step {
            Value::String(op) => Some(Self {
                op: op.clone(),
                args: Vec::new(),
            }),
            Value::Array(items) => Some(Self {
                op: items.first()?.as_str()?.to_owned(),
                args: items[1..].to_vec(),
            }),
            _ => None,
        }
    }
}

/// The bytes of a codec result: text, or `{"$b64": …}` for binary output; any other JSON as
/// its text.
pub fn result_bytes(data: &Value) -> Result<Vec<u8>, String> {
    match data {
        Value::String(s) => Ok(s.clone().into_bytes()),
        Value::Object(o) => {
            let b64 = o.get("$b64").and_then(Value::as_str).unwrap_or_default();
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| e.to_string())
        }
        other => Ok(other.to_string().into_bytes()),
    }
}

/// Pipes `data` through `recipe` (a JSON array of helper names or `[name, args…]`), or runs it
/// backwards when `reverse` is set, on the sandboxed hook engine and its budgets.
///
/// Fails on input over 1 MiB, a malformed recipe, a helper error or an exhausted budget.
pub fn run_recipe(
    data: &[u8],
    recipe: &serde_json::Value,
    reverse: bool,
) -> Result<Vec<u8>, String> {
    run_recipe_with(data, recipe, reverse, true)
}

/// Like [`run_recipe`], with compression helpers (`*_compress`, including as inverses of
/// `*_decompress` when `reverse` is set) forbidden when `allow_compress` is `false`.
pub fn run_recipe_with(
    data: &[u8],
    recipe: &serde_json::Value,
    reverse: bool,
    allow_compress: bool,
) -> Result<Vec<u8>, String> {
    if data.len() > MAX_DATA_BYTES {
        return Err("data over 1 MiB".into());
    }
    crate::bake::check_recipe(recipe, reverse)?;
    let seed = match first_op_expects_map(recipe, reverse) {
        Some(op) => parse_json_object(data, &op)?,
        None => Dynamic::from_blob(data.to_vec()),
    };
    let steps = rhai::serde::to_dynamic(recipe).map_err(|e| format!("recipe: {e}"))?;
    let deadline = Some(Instant::now() + RECIPE_DEADLINE);
    let budget = if allow_compress {
        BudgetGuard::enter(deadline)
    } else {
        BudgetGuard::enter_no_compress(deadline)
    };
    let out = ENGINE.call_fn_with_options::<Dynamic>(
        CallFnOptions::new().eval_ast(false).rewind_scope(true),
        &mut Scope::new(),
        &RECIPE_AST,
        if reverse { "rev" } else { "fwd" },
        (seed, steps),
    );
    match budget.tripped() {
        Some(Tripped::Timeout) => return Err("timeout".into()),
        Some(Tripped::StepLimit) => return Err("step limit".into()),
        None => {}
    }
    let out = out.map_err(|e| e.to_string())?;
    format_output(out, "codec.bake", true)
}

/// If the first resolved step of `recipe` (accounting for `reverse`) expects a `"map"` as its
/// `data` parameter, returns that step's resolved operation name.
fn first_op_expects_map<'a>(recipe: &'a serde_json::Value, reverse: bool) -> Option<Cow<'a, str>> {
    let steps = recipe.as_array()?;
    let step = if reverse {
        steps.last()?
    } else {
        steps.first()?
    };
    let name = step
        .as_str()
        .or_else(|| step.get(0).and_then(|v| v.as_str()))?;
    let resolved = if !reverse {
        Cow::Borrowed(name)
    } else {
        match name {
            "query_parse" => Cow::Borrowed("query_encode"),
            "query_encode" => Cow::Borrowed("query_parse"),
            "protobuf_decode_raw" => Cow::Borrowed("protobuf_encode_raw"),
            "protobuf_encode_raw" => Cow::Borrowed("protobuf_decode_raw"),
            _ => {
                if let Some(stem) = name.strip_suffix("_decode") {
                    Cow::Owned(format!("{stem}_encode"))
                } else if let Some(stem) = name.strip_suffix("_encode") {
                    Cow::Owned(format!("{stem}_decode"))
                } else {
                    Cow::Borrowed(name)
                }
            }
        }
    };
    let expects_map = crate::bake::RECIPE_OPS
        .iter()
        .find(|(n, _)| *n == resolved.as_ref())
        .is_some_and(|(_, params)| {
            let pos = crate::bake::data_arg(&resolved);
            params.get(pos).is_some_and(|(_, kind)| *kind == "map")
        });
    expects_map.then_some(resolved)
}

/// Parses UTF-8 `data` as a JSON object into a Rhai `Map` for map-taking recipe entry operations.
fn parse_json_object(data: &[u8], op: &str) -> Result<Dynamic, String> {
    let text = std::str::from_utf8(data).map_err(|_| format!("expected JSON object for {op}"))?;
    let val: Dynamic =
        serde_json::from_str(text).map_err(|e| format!("expected JSON object for {op}: {e}"))?;
    if !val.is_map() {
        return Err(format!("expected JSON object for {op}"));
    }
    Ok(val)
}

/// Example Decoder scripts for [`run_script`]: (name, source).
pub const SCRIPT_EXAMPLES: [(&str, &str); 5] = [
    ("Upper case", "input.to_upper()"),
    ("JWT header and payload", "jwt_decode(input)"),
    (
        "Base64, then URL decode",
        "bake(input, [\"base64_decode\", \"url_decode\"])",
    ),
    ("SHA-256 (hex)", "sha256_hex(input)"),
    (
        "HMAC-SHA256 with key \"secret\" (hex)",
        "hmac_sha256_hex(\"secret\", input)",
    ),
];

/// Runs a Rhai transform on `data` in the hook sandbox: a source defining `fn transform(input)`,
/// or a body over `input` (wrapped as that function). `input` is a string when `data` is UTF-8,
/// else a blob. A blob or string result is returned as bytes; a map or array as pretty JSON;
/// numbers and booleans as text. 2 s and the hook engine's operation budget.
pub fn run_script(source: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    run_script_with(source, data, true)
}

/// Like [`run_script`], with compression helpers (`*_compress`, including via `bake`/`unbake`)
/// forbidden when `allow_compress` is `false` (used when the input carries a vault secret).
pub fn run_script_with(source: &str, data: &[u8], allow_compress: bool) -> Result<Vec<u8>, String> {
    const ENTRY: &str = "transform";
    let src = source.trim();
    if src.is_empty() {
        return Err("script is empty".into());
    }
    if src.len() > crate::MAX_SOURCE_BYTES {
        return Err("script over 64 KiB".into());
    }
    if data.len() > MAX_DATA_BYTES {
        return Err("data over 1 MiB".into());
    }
    let defines = |ast: &AST| {
        ast.iter_functions()
            .any(|f| f.name == ENTRY && f.params.len() == 1)
    };
    let ast = match ENGINE.compile(src) {
        Ok(ast) if defines(&ast) => ast,
        _ => ENGINE
            .compile(format!("fn {ENTRY}(input) {{\n{src}\n}}"))
            .map_err(|e| format!("compile: {e}"))?,
    }
    .clone_functions_only();
    let arg = match std::str::from_utf8(data) {
        Ok(text) => Dynamic::from(text.to_owned()),
        Err(_) => Dynamic::from_blob(data.to_vec()),
    };
    let deadline = Some(Instant::now() + RECIPE_DEADLINE);
    let budget = if allow_compress {
        BudgetGuard::enter(deadline)
    } else {
        BudgetGuard::enter_no_compress(deadline)
    };
    let out = ENGINE.call_fn_with_options::<Dynamic>(
        CallFnOptions::new().eval_ast(false).rewind_scope(true),
        &mut Scope::new(),
        &ast,
        ENTRY,
        (arg,),
    );
    match budget.tripped() {
        Some(Tripped::Timeout) => return Err("timeout".into()),
        Some(Tripped::StepLimit) => return Err("step limit".into()),
        None => {}
    }
    let out = out.map_err(|e| e.to_string())?;
    format_output(out, "codec.script", false)
}

/// Formats a script or recipe result as bytes, enforcing [`MAX_DATA_BYTES`] and `check_shape`.
fn format_output(out: Dynamic, func: &str, allow_unit: bool) -> Result<Vec<u8>, String> {
    if out.is_blob() {
        let bytes = out.cast::<rhai::Blob>();
        if bytes.len() > MAX_DATA_BYTES {
            return Err(format!("{func}: output exceeds {MAX_DATA_BYTES} bytes"));
        }
        return Ok(bytes);
    }
    if out.is_string() {
        let s = out.into_immutable_string().unwrap_or_default();
        if s.len() > MAX_DATA_BYTES {
            return Err(format!("{func}: output exceeds {MAX_DATA_BYTES} bytes"));
        }
        return Ok(s.as_bytes().to_vec());
    }
    if out.is_unit() {
        if allow_unit {
            return Ok(Vec::new());
        }
        return Err("the script returned nothing".to_owned());
    }
    if out.is_map() || out.is_array() {
        crate::stdlib::check_shape(&out, func).map_err(|e| e.to_string())?;
        let mut w = crate::stdlib::BoundedWriter::new(MAX_DATA_BYTES);
        serde_json::to_writer_pretty(&mut w, &json_of(&out)).map_err(|e| format!("{func}: {e}"))?;
        return Ok(w.buf);
    }
    let bytes = out.to_string().into_bytes();
    if bytes.len() > MAX_DATA_BYTES {
        return Err(format!("{func}: output exceeds {MAX_DATA_BYTES} bytes"));
    }
    Ok(bytes)
}
/// `value` as JSON for display; blobs (a JWT signature, a digest) become hex strings.
fn json_of(value: &Dynamic) -> serde_json::Value {
    if let Some(blob) = value.read_lock::<rhai::Blob>() {
        return hex::encode(&*blob).into();
    }
    if let Some(map) = value.read_lock::<rhai::Map>() {
        return map
            .iter()
            .map(|(k, v)| (k.to_string(), json_of(v)))
            .collect();
    }
    if let Some(items) = value.read_lock::<rhai::Array>() {
        return items.iter().map(json_of).collect();
    }
    rhai::serde::from_dynamic(value).unwrap_or_else(|_| value.to_string().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every listed parameter list (and the shortest one) names an overload the engine has:
    /// a recipe step with those arguments never fails as an unknown operation.
    #[test]
    fn recipe_op_params_match_the_registered_arity() {
        let sample = |kind: &str| match kind {
            "string" => serde_json::json!("a"),
            "int" => serde_json::json!(16),
            "bool" => serde_json::json!(true),
            "map" => serde_json::json!({}),
            _ => serde_json::json!("k"),
        };
        for op in recipe_ops() {
            let data_kind = op.params[op.data_arg].1;
            for n in [op.min_args, op.params.len()] {
                let mut step = vec![serde_json::json!(op.name)];
                step.extend(
                    op.params[..n]
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != op.data_arg)
                        .map(|(_, (_, k))| sample(k)),
                );
                // The piped value starts as a blob: make it the kind the helper reads.
                let lead = match data_kind {
                    "string" => vec![serde_json::json!("hex_encode")],
                    "map" => vec![serde_json::json!("query_parse")],
                    _ => Vec::new(),
                };
                let mut recipe = lead;
                recipe.push(serde_json::Value::Array(step));
                if let Err(e) = run_recipe(b"a=1", &serde_json::Value::Array(recipe), false) {
                    assert!(
                        !e.contains("unknown operation"),
                        "{} with {n} args: {e}",
                        op.name
                    );
                }
            }
        }
    }

    #[test]
    fn script_body_and_fn_forms() {
        assert_eq!(run_script("input.to_upper()", b"abc").unwrap(), b"ABC");
        assert_eq!(
            run_script("fn transform(input) { base64_encode(input) }", b"hi").unwrap(),
            b"aGk="
        );
    }

    #[test]
    fn script_examples_run() {
        for (name, source) in SCRIPT_EXAMPLES {
            let input: &[u8] = match name {
                "JWT header and payload" => b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
                "Base64, then URL decode" => b"JTNDYSUzRQ==",
                _ => b"abc",
            };
            let out = run_script(source, input).unwrap_or_else(|e| panic!("{name}: {e}"));
            match name {
                "JWT header and payload" => {
                    assert!(String::from_utf8_lossy(&out).contains("\"sub\""), "{name}")
                }
                "Base64, then URL decode" => assert_eq!(out, b"<a>"),
                _ => assert!(!out.is_empty(), "{name} returned nothing"),
            }
        }
    }

    #[test]
    fn script_limits() {
        assert_eq!(run_script("  ", b"x").unwrap_err(), "script is empty");
        let looped = run_script("loop {}", b"x").unwrap_err();
        assert!(looped == "step limit" || looped == "timeout", "{looped}");
        assert!(run_script("let", b"x").unwrap_err().starts_with("compile:"));
        assert_eq!(
            run_script("()", b"x").unwrap_err(),
            "the script returned nothing"
        );
    }
    #[test]
    fn smart_decode_peels_base64_then_percent() {
        let (out, recipe) = smart_decode(b"JTNDYSUzRQ==");
        assert_eq!(out, b"<a>");
        assert_eq!(recipe, ["base64_decode", "percent_decode"]);
    }

    #[test]
    fn recipe_round_trips() {
        let recipe = serde_json::json!(["base64_encode"]);
        let enc = run_recipe(b"hi there", &recipe, false).unwrap();
        assert_eq!(enc, b"aGkgdGhlcmU=");
        assert_eq!(run_recipe(&enc, &recipe, true).unwrap(), b"hi there");
    }

    #[test]
    fn recipes_cannot_call_the_recipe_runner() {
        let err = run_recipe(
            b"x",
            &serde_json::json!([["fwd", ["base64_encode"]]]),
            false,
        )
        .expect_err("nested recipe");
        assert!(err.contains("fwd is not a recipe operation"), "{err}");
    }

    #[test]
    fn recipe_limits_hold() {
        use serde_json::json;
        let err = |r: serde_json::Value| run_recipe(b"x", &r, false).unwrap_err();
        assert_eq!(
            err(json!([["hmac", "a".repeat(70_000), "sha256"]])),
            "recipe over 64 KiB"
        );
        assert_eq!(
            err(json!(vec!["base64_encode"; 65])),
            "recipe exceeds 64 steps"
        );
        let e = err(json!([["rsa_encrypt", [[[1]]]]]));
        assert!(e.contains("nested deeper than 4"), "{e}");
        assert_eq!(
            err(json!(["local_rpc"])),
            "step 1: local_rpc is not a recipe operation"
        );
        assert!(run_recipe(b"x", &json!(["to_upper"]), false).is_err());
    }

    #[test]
    fn recipe_honors_its_deadline() {
        let g = BudgetGuard::enter(Some(Instant::now() - Duration::from_millis(1)));
        let err = ENGINE
            .call_fn::<Dynamic>(
                &mut Scope::new(),
                &RECIPE_AST,
                "fwd",
                (
                    Dynamic::from("x"),
                    rhai::Array::from([Dynamic::from("base64_encode")]),
                ),
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("bake: timeout"), "{err}");
        assert_eq!(g.tripped(), Some(Tripped::Timeout));
    }

    #[test]
    fn recipe_refuses_bad_input() {
        assert!(run_recipe(b"x", &serde_json::json!("base64_encode"), false).is_err());
        assert!(run_recipe(b"x", &serde_json::json!(["no_such_helper"]), false).is_err());
        let big = vec![b'a'; MAX_DATA_BYTES + 1];
        assert_eq!(
            run_recipe(&big, &serde_json::json!([]), false).unwrap_err(),
            "data over 1 MiB"
        );
    }

    #[test]
    fn recipe_caps_exponential_native_expansion() {
        let recipe = serde_json::json!(vec!["html_encode_all"; 14]);
        let err = run_recipe(b"a", &recipe, false).unwrap_err();
        assert!(
            err.to_ascii_lowercase().contains("too large") || err.contains("1 MiB"),
            "{err}"
        );
    }

    #[test]
    fn script_rejects_refcounted_array_oom_and_oversized_json() {
        // 05_script_hook_utils-04: 512 KiB refcounted string x 10,000 in an array must fail
        // cleanly without OOMing.
        let oom_poc = r#"
            let s = "a";
            for i in 0..19 { s += s; }
            let a = [];
            for i in 0..10000 { a.push(s); }
            a
        "#;
        let err = run_script(oom_poc, b"").expect_err("refcounted array bomb must fail");
        assert!(
            err.contains("exceeds 1048576 bytes") || err.to_ascii_lowercase().contains("too large"),
            "{err}"
        );

        // Directly verify format_output's check_shape rejects a refcounted 512 KiB x 10,000 array
        // before json_of can allocate GiBs (defense-in-depth even if a native op bypasses Rhai).
        let big_str: rhai::ImmutableString = "a".repeat(512 * 1024).into();
        let refcounted: rhai::Array = (0..10_000)
            .map(|_| Dynamic::from(big_str.clone()))
            .collect();
        let err = format_output(Dynamic::from_array(refcounted), "codec.script", false)
            .expect_err("format_output must reject refcounted array before json_of");
        assert!(err.contains("exceeds 1048576 bytes"), "{err}");

        // Blob hex expansion (2x) past MAX_DATA_BYTES is caught by BoundedWriter.
        let blob_expand = "let b = blob(600000, 0xaa); [b]";
        let err = run_script(blob_expand, b"").expect_err("2x hex expansion must fail");
        assert!(err.contains("exceeds 1048576 bytes"), "{err}");

        // JSON control-char escape expansion (6x) past MAX_DATA_BYTES is caught by BoundedWriter.
        let escape_expand = r#"let s = "\x01"; for i in 0..18 { s += s; } [s]"#;
        let err = run_script(escape_expand, b"").expect_err("6x JSON escape expansion must fail");
        assert!(err.contains("exceeds 1048576 bytes"), "{err}");

        // Loop-constructed deep nesting must fail instead of overflowing the stack.
        let deep = "let a = []; for i in 0..300 { a = [a]; } a";
        let err = run_script(deep, b"").expect_err("deep nesting must fail");
        assert!(err.contains("nested deeper than"), "{err}");

        // Primitives still format as text and unit still errors in run_script.
        assert_eq!(run_script("true", b"").unwrap(), b"true");
        assert_eq!(run_script("42", b"").unwrap(), b"42");
        assert_eq!(
            run_script("()", b"").unwrap_err(),
            "the script returned nothing"
        );
    }

    #[test]
    fn run_script_with_and_run_recipe_with_block_compression_when_disallowed() {
        use serde_json::json;

        for expr in [
            "gzip_compress(input)",
            "zlib_compress(input)",
            "deflate_compress(input)",
            "zstd_compress(input)",
            r#"bake(input, ["gzip_compress"])"#,
            r#"bake(input, ["deflate_compress"])"#,
            r#"unbake(input, ["gzip_decompress"])"#,
            r#"unbake(input, ["zlib_decompress"])"#,
            r#"unbake(input, ["deflate_decompress"])"#,
            r#"unbake(input, ["zstd_decompress"])"#,
        ] {
            let err = run_script_with(expr, b"secret+guess", false).expect_err(&format!(
                "{expr} must be rejected when allow_compress=false"
            ));
            assert!(
                err.contains("compressing a secret is not allowed"),
                "{expr}: {err}"
            );
            // Allowed when allow_compress = true.
            assert!(
                run_script_with(expr, b"plain", true).is_ok(),
                "{expr} should succeed when allow_compress=true"
            );
        }

        // Non-compression helpers and decompression still work with allow_compress = false.
        assert_eq!(
            run_script_with("base64_encode(input)", b"hi", false).unwrap(),
            b"aGk="
        );
        let gz = run_script("gzip_compress(input)", b"hello").unwrap();
        assert_eq!(
            run_script_with("gzip_decompress(input)", &gz, false).unwrap(),
            b"hello"
        );

        // run_recipe_with also honors allow_compress = false on forward compress and reverse decompress.
        let err = run_recipe_with(b"secret", &json!(["gzip_compress"]), false, false).unwrap_err();
        assert!(err.contains("compressing a secret is not allowed"), "{err}");
        let err =
            run_recipe_with(b"secret", &json!(["deflate_decompress"]), true, false).unwrap_err();
        assert!(err.contains("compressing a secret is not allowed"), "{err}");
        assert_eq!(
            run_recipe_with(b"hi", &json!(["base64_encode"]), false, false).unwrap(),
            b"aGk="
        );

        // BudgetGuard restores no_compress = false so subsequent runs on the same thread compress.
        assert!(run_script("gzip_compress(input)", b"after").is_ok());
    }

    #[test]
    fn recipe_supports_regex_structured_and_map_ops() {
        use serde_json::{Value, json};

        // All 5 regex_* ops directly on raw bytes (Blob input) without `as_string`.
        assert_eq!(
            run_recipe(b"abc123", &json!([["regex_is_match", "\\d+"]]), false).unwrap(),
            b"true"
        );
        assert_eq!(
            run_recipe(b"abc", &json!([["regex_is_match", "\\d+"]]), false).unwrap(),
            b"false"
        );
        assert_eq!(
            run_recipe(b"abc123def", &json!([["regex_find", "\\d+"]]), false).unwrap(),
            b"123"
        );
        // Miss returns `()` -> empty output in run_recipe (not an error).
        assert_eq!(
            run_recipe(b"abc", &json!([["regex_find", "\\d+"]]), false).unwrap(),
            b""
        );
        let all: Value = serde_json::from_slice(
            &run_recipe(b"a1b22c333", &json!([["regex_find_all", "\\d+"]]), false).unwrap(),
        )
        .unwrap();
        assert_eq!(all, json!(["1", "22", "333"]));
        let caps: Value = serde_json::from_slice(
            &run_recipe(
                b"a1b",
                &json!([["regex_captures_all", "([a-z])(\\d+)?"]]),
                false,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(caps, json!([["a1", "a", "1"], ["b", "b", null]]));
        assert_eq!(
            run_recipe(
                b"abc123",
                &json!([["regex_replace_all", "\\d+", ""]]),
                false
            )
            .unwrap(),
            b"abc"
        );
        let err = run_recipe(b"\xff\xfe", &json!([["regex_is_match", "a"]]), false).unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");

        // query_parse / query_encode forward, reverse, and multi-step pipeline.
        let parsed = run_recipe(b"a=1&b=2&a=3", &json!(["query_parse"]), false).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&parsed).unwrap(),
            json!({"a": ["1", "3"], "b": ["2"]})
        );
        assert_eq!(
            run_recipe(&parsed, &json!(["query_encode"]), false).unwrap(),
            b"a=1&a=3&b=2"
        );
        assert_eq!(
            run_recipe(&parsed, &json!(["query_parse"]), true).unwrap(),
            b"a=1&a=3&b=2"
        );
        let rev_parsed = run_recipe(b"a=1&b=2", &json!(["query_encode"]), true).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&rev_parsed).unwrap(),
            json!({"a": ["1"], "b": ["2"]})
        );
        assert_eq!(
            run_recipe(b"b=2&a=1", &json!(["query_parse", "query_encode"]), false).unwrap(),
            b"a=1&b=2"
        );

        // protobuf_decode_raw / protobuf_encode_raw forward, reverse, and multi-step.
        let pb = crate::protobuf::encode(
            &json!({"1": 150, "2": "testing", "3": {"1": -1}, "4": [1, 2], "5": {"$bytes": "AAE="}}),
        )
        .unwrap();
        let pb_json = run_recipe(&pb, &json!(["protobuf_decode_raw"]), false).unwrap();
        assert_eq!(
            run_recipe(&pb_json, &json!(["protobuf_encode_raw"]), false).unwrap(),
            pb
        );
        assert_eq!(
            run_recipe(&pb_json, &json!(["protobuf_decode_raw"]), true).unwrap(),
            pb
        );
        let pb_rev = run_recipe(&pb, &json!(["protobuf_encode_raw"]), true).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&pb_rev).unwrap(),
            serde_json::from_slice::<Value>(&pb_json).unwrap()
        );
        assert_eq!(
            run_recipe(
                &pb,
                &json!(["protobuf_decode_raw", "protobuf_encode_raw"]),
                false
            )
            .unwrap(),
            pb
        );

        // jwt_sign -> jwt_decode single-step recipes.
        let token = run_recipe(
            br#"{"alg":"HS256","typ":"JWT"}"#,
            &json!([["jwt_sign", {"sub": "42"}, "secret"]]),
            false,
        )
        .unwrap();
        let decoded: Value =
            serde_json::from_slice(&run_recipe(&token, &json!(["jwt_decode"]), false).unwrap())
                .unwrap();
        assert_eq!(decoded["header"]["alg"], json!("HS256"));
        assert_eq!(decoded["payload"]["sub"], json!("42"));
        assert!(decoded["signature"].as_str().is_some_and(|s| s.len() == 64));

        // json_decode on all JSON value kinds.
        assert_eq!(
            serde_json::from_slice::<Value>(
                &run_recipe(br#"{"k":1}"#, &json!(["json_decode"]), false).unwrap()
            )
            .unwrap(),
            json!({"k": 1})
        );
        assert_eq!(
            serde_json::from_slice::<Value>(
                &run_recipe(b"[1,2]", &json!(["json_decode"]), false).unwrap()
            )
            .unwrap(),
            json!([1, 2])
        );
        assert_eq!(
            run_recipe(b"true", &json!(["json_decode"]), false).unwrap(),
            b"true"
        );
        assert_eq!(
            run_recipe(b"42", &json!(["json_decode"]), false).unwrap(),
            b"42"
        );
        assert_eq!(
            run_recipe(b"\"hi\"", &json!(["json_decode"]), false).unwrap(),
            b"hi"
        );
        assert_eq!(
            run_recipe(b"null", &json!(["json_decode"]), false).unwrap(),
            b""
        );

        // Map-taking entry ops reject non-JSON / non-object input clearly.
        for (data, recipe, rev, op) in [
            (
                b"not json".as_slice(),
                json!(["query_encode"]),
                false,
                "query_encode",
            ),
            (
                b"[1,2]".as_slice(),
                json!(["query_encode"]),
                false,
                "query_encode",
            ),
            (
                b"\xff".as_slice(),
                json!(["protobuf_encode_raw"]),
                false,
                "protobuf_encode_raw",
            ),
            (
                b"\"str\"".as_slice(),
                json!([["jwt_sign", {}, "k"]]),
                false,
                "jwt_sign",
            ),
            (
                b"[1]".as_slice(),
                json!(["query_parse"]),
                true,
                "query_encode",
            ),
        ] {
            let err = run_recipe(data, &recipe, rev).unwrap_err();
            assert!(
                err.contains(&format!("expected JSON object for {op}")),
                "{op}: {err}"
            );
        }
    }

    #[test]
    fn every_single_step_recipe_op_succeeds() {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::rsa::KeySize;
        use aws_lc_rs::signature::{self as lc_sig, KeyPair};
        use serde_json::json;

        let rng = SystemRandom::new();
        let rsa_kp = aws_lc_rs::rsa::KeyPair::generate(KeySize::Rsa2048).expect("RSA keygen");
        let rsa_pub_pem = pem::encode(&pem::Pem::new(
            "PUBLIC KEY",
            rsa_kp.public_key().as_der().expect("SPKI").as_ref(),
        ));
        let mut rsa_sig = vec![0u8; rsa_kp.public_modulus_len()];
        rsa_kp
            .sign(&lc_sig::RSA_PKCS1_SHA256, &rng, b"hello", &mut rsa_sig)
            .expect("RSA sign");
        let p256 =
            lc_sig::EcdsaKeyPair::generate_pkcs8(&lc_sig::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .expect("P-256");
        let p256_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", p256.as_ref()));
        let ed = lc_sig::Ed25519KeyPair::generate_pkcs8(&rng).expect("Ed25519");
        let ed_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", ed.as_ref()));

        let key16 = "0123456789abcdef";
        let key32 = "0123456789abcdef0123456789abcdef";
        let key8 = "01234567";
        let iv16 = "fedcba9876543210";
        let iv8 = "76543210";
        let nonce12 = "0123456789ab";

        let aes_gcm_ct = run_recipe(
            b"hello",
            &json!([["aes_gcm_encrypt", key16, nonce12, ""]]),
            false,
        )
        .unwrap();
        let aes_cbc_ct =
            run_recipe(b"hello", &json!([["aes_cbc_encrypt", key16, iv16]]), false).unwrap();
        let aes_ecb_ct = run_recipe(b"hello", &json!([["aes_ecb_encrypt", key16]]), false).unwrap();
        let des_cbc_ct =
            run_recipe(b"hello", &json!([["des_cbc_encrypt", key8, iv8]]), false).unwrap();
        let des_ecb_ct = run_recipe(b"hello", &json!([["des_ecb_encrypt", key8]]), false).unwrap();
        let chacha_ct = run_recipe(
            b"hello",
            &json!([["chacha20_poly1305_encrypt", key32, nonce12, ""]]),
            false,
        )
        .unwrap();
        let gz = run_recipe(b"hello", &json!(["gzip_compress"]), false).unwrap();
        let zl = run_recipe(b"hello", &json!(["zlib_compress"]), false).unwrap();
        let df = run_recipe(b"hello", &json!(["deflate_compress"]), false).unwrap();
        let zs = run_recipe(b"hello", &json!(["zstd_compress"]), false).unwrap();
        let br = hex::decode("0f028068656c6c6f03").unwrap();
        let jwt = run_recipe(
            br#"{"alg":"HS256"}"#,
            &json!([["jwt_sign", {"sub": "1"}, "k"]]),
            false,
        )
        .unwrap();

        // Also explicitly verify rsa_verify returns "true" for valid sig and "false" for bad sig.
        assert_eq!(
            run_recipe(
                b"hello",
                &json!([["rsa_verify", &rsa_pub_pem, "bad-sig"]]),
                false
            )
            .unwrap(),
            b"false"
        );
        // Valid signature via hex_decode in a multi-step check + direct single-step rsa_verify.
        let verify_script = format!(
            "rsa_verify({:?}, \"hello\", hex_decode({:?}))",
            rsa_pub_pem,
            hex::encode(&rsa_sig)
        );
        assert_eq!(run_script(&verify_script, b"").unwrap(), b"true");

        for op in recipe_ops() {
            let (data, step): (Vec<u8>, serde_json::Value) = match op.name {
                "base64_decode" => (b"aGVsbG8=".to_vec(), json!("base64_decode")),
                "base64url_decode" => (b"aGVsbG8".to_vec(), json!("base64url_decode")),
                "base32_decode" => (b"NBSWY3DP".to_vec(), json!("base32_decode")),
                "base32hex_decode" => (b"D1IMOR3F".to_vec(), json!("base32hex_decode")),
                "base58_decode" => (b"Cn8eVZg".to_vec(), json!("base58_decode")),
                "base62_decode" => (b"7tQLFHz".to_vec(), json!("base62_decode")),
                "base85_decode" => (b"BOu!rDZ".to_vec(), json!("base85_decode")),
                "hex_decode" => (b"68656c6c6f".to_vec(), json!("hex_decode")),
                "binary_decode" => (b"01101000".to_vec(), json!("binary_decode")),
                "octal_decode" => (b"150".to_vec(), json!("octal_decode")),
                "decimal_decode" => (b"104".to_vec(), json!("decimal_decode")),
                "url_decode" => (b"a+b%20c".to_vec(), json!("url_decode")),
                "percent_decode" => (b"a%20b".to_vec(), json!("percent_decode")),
                "query_parse" => (b"a=1&b=2".to_vec(), json!("query_parse")),
                "query_encode" => (br#"{"a":"1"}"#.to_vec(), json!("query_encode")),
                "html_encode_all" => (b"<a>".to_vec(), json!(["html_encode_all", "hex"])),
                "unicode_escape" => (b"a".to_vec(), json!(["unicode_escape", "\\u"])),
                "unicode_escape_all" => (b"a".to_vec(), json!(["unicode_escape_all", "\\u"])),
                "punycode_encode" => (
                    "bücher.example".as_bytes().to_vec(),
                    json!("punycode_encode"),
                ),
                "punycode_decode" => (b"xn--bcher-kva.example".to_vec(), json!("punycode_decode")),
                "text_encode" => (b"hello".to_vec(), json!(["text_encode", "utf-8"])),
                "text_decode" => (b"hello".to_vec(), json!(["text_decode", "utf-8"])),
                "json_decode" => (br#"{"a":1}"#.to_vec(), json!("json_decode")),
                "jwt_decode" => (jwt.clone(), json!("jwt_decode")),
                "jwt_sign" => (
                    br#"{"alg":"HS256"}"#.to_vec(),
                    json!(["jwt_sign", {"sub": "1"}, "k"]),
                ),
                "protobuf_decode_raw" => (vec![0x08, 0x96, 0x01], json!("protobuf_decode_raw")),
                "protobuf_encode_raw" => (br#"{"1":150}"#.to_vec(), json!("protobuf_encode_raw")),
                "gzip_decompress" => (gz.clone(), json!("gzip_decompress")),
                "zlib_decompress" => (zl.clone(), json!("zlib_decompress")),
                "deflate_decompress" => (df.clone(), json!("deflate_decompress")),
                "zstd_decompress" => (zs.clone(), json!("zstd_decompress")),
                "brotli_decompress" => (br.clone(), json!("brotli_decompress")),
                "hash" => (b"hello".to_vec(), json!(["hash", "sha256"])),
                "hmac_sha1" | "hmac_sha1_hex" | "hmac_sha256" | "hmac_sha256_hex"
                | "hmac_sha512" | "hmac_sha512_hex" => (b"hello".to_vec(), json!([op.name, "key"])),
                "hmac" => (b"hello".to_vec(), json!(["hmac", "key", "sha256"])),
                "hkdf" => (
                    b"hello".to_vec(),
                    json!(["hkdf", "salt", "info", 16, "sha256"]),
                ),
                "aes_gcm_encrypt" => (
                    b"hello".to_vec(),
                    json!(["aes_gcm_encrypt", key16, nonce12, ""]),
                ),
                "aes_gcm_decrypt" => (
                    aes_gcm_ct.clone(),
                    json!(["aes_gcm_decrypt", key16, nonce12, ""]),
                ),
                "aes_cbc_encrypt" => (b"hello".to_vec(), json!(["aes_cbc_encrypt", key16, iv16])),
                "aes_cbc_decrypt" => (aes_cbc_ct.clone(), json!(["aes_cbc_decrypt", key16, iv16])),
                "aes_ecb_encrypt" => (b"hello".to_vec(), json!(["aes_ecb_encrypt", key16])),
                "aes_ecb_decrypt" => (aes_ecb_ct.clone(), json!(["aes_ecb_decrypt", key16])),
                "aes_ctr_encrypt" | "aes_ctr_decrypt" | "aes_cfb_encrypt" | "aes_cfb_decrypt" => {
                    (b"hello".to_vec(), json!([op.name, key16, iv16]))
                }
                "des_cbc_encrypt" => (b"hello".to_vec(), json!(["des_cbc_encrypt", key8, iv8])),
                "des_cbc_decrypt" => (des_cbc_ct.clone(), json!(["des_cbc_decrypt", key8, iv8])),
                "des_ecb_encrypt" => (b"hello".to_vec(), json!(["des_ecb_encrypt", key8])),
                "des_ecb_decrypt" => (des_ecb_ct.clone(), json!(["des_ecb_decrypt", key8])),
                "chacha20_poly1305_encrypt" => (
                    b"hello".to_vec(),
                    json!(["chacha20_poly1305_encrypt", key32, nonce12, ""]),
                ),
                "chacha20_poly1305_decrypt" => (
                    chacha_ct.clone(),
                    json!(["chacha20_poly1305_decrypt", key32, nonce12, ""]),
                ),
                "rc4" | "xor" => (b"hello".to_vec(), json!([op.name, "key"])),
                "rsa_encrypt" => (b"hello".to_vec(), json!(["rsa_encrypt", &rsa_pub_pem])),
                "rsa_verify" => (
                    b"hello".to_vec(),
                    json!(["rsa_verify", &rsa_pub_pem, "bad-sig"]),
                ),
                "ecdsa_sign" => (b"hello".to_vec(), json!(["ecdsa_sign", &p256_pem])),
                "ed25519_sign" => (b"hello".to_vec(), json!(["ed25519_sign", &ed_pem])),
                "regex_is_match" | "regex_find" | "regex_find_all" | "regex_captures_all" => {
                    (b"a1b2".to_vec(), json!([op.name, "(\\d+)"]))
                }
                "regex_replace_all" => {
                    (b"a1b2".to_vec(), json!(["regex_replace_all", "\\d+", "#"]))
                }
                _ => (b"hello".to_vec(), json!(op.name)),
            };
            run_recipe(&data, &json!([step]), false)
                .unwrap_or_else(|e| panic!("single-step {} failed: {e}", op.name));
        }
    }

    #[test]
    fn op_fields_and_recipes() {
        use serde_json::json;
        let f =
            |n: &str, k: &str, t: &str, on: bool| (n.to_owned(), k.to_owned(), t.to_owned(), on);
        assert_eq!(
            form_args(
                &[
                    f("key", "bytes", "k", false),
                    f("n", "int", "16", false),
                    f("raw", "bool", "", true)
                ],
                1
            )
            .unwrap(),
            [json!("k"), json!(16), json!(true)]
        );
        // Empty required int and map fail with "Fill <name>.".
        assert_eq!(
            form_args(&[f("len", "int", "", false)], 1).unwrap_err(),
            "Fill len."
        );
        assert_eq!(
            form_args(&[f("payload", "map", "   ", false)], 1).unwrap_err(),
            "Fill payload."
        );
        // Required bytes/string fields allow empty and whitespace-only values (AEAD AAD, HKDF
        // salt/info, regex_replace_all replacement).
        assert_eq!(
            form_args(
                &[
                    f("key", "bytes", "0123456789abcdef", false),
                    f("nonce", "bytes", "0123456789ab", false),
                    f("aad", "bytes", "", false),
                ],
                3
            )
            .unwrap(),
            [json!("0123456789abcdef"), json!("0123456789ab"), json!("")]
        );
        assert_eq!(
            form_args(
                &[
                    f("salt", "bytes", "", false),
                    f("info", "bytes", "", false),
                    f("len", "int", "16", false),
                    f("alg", "string", "", false),
                ],
                3
            )
            .unwrap(),
            [json!(""), json!(""), json!(16)]
        );
        assert_eq!(
            form_args(
                &[
                    f("pattern", "string", "\\d+", false),
                    f("replacement", "string", "", false),
                ],
                2
            )
            .unwrap(),
            [json!("\\d+"), json!("")]
        );
        assert_eq!(
            form_args(
                &[
                    f("pattern", "string", "\\d+", false),
                    f("replacement", "string", " ", false),
                ],
                2
            )
            .unwrap(),
            [json!("\\d+"), json!(" ")]
        );
        assert_eq!(
            form_args(&[f("sep", "string", " ", false)], 0).unwrap(),
            [json!(" ")],
            "an optional whitespace separator stays preserved"
        );
        assert_eq!(
            form_args(
                &[
                    f("key", "bytes", "k", false),
                    f("iv", "bytes", "", false),
                    f("n", "int", "3", false)
                ],
                1
            )
            .unwrap(),
            [json!("k")],
            "an empty optional field ends the arguments"
        );
        assert!(form_args(&[f("n", "int", "x", false)], 1).is_err());
        assert!(form_args(&[f("o", "map", "[1]", false)], 1).is_err());
        let step = RecipeStep::of(&json!(["aes_cbc_decrypt", "k", "iv"])).unwrap();
        assert_eq!(step.op, "aes_cbc_decrypt");
        assert_eq!(step.bake(), json!(["aes_cbc_decrypt", "k", "iv"]));
        assert_eq!(
            RecipeStep::of(&json!("base64_decode")).unwrap().bake(),
            json!("base64_decode")
        );
        let recipes = vec![Recipe {
            name: "jwt".into(),
            steps: vec![step],
        }];
        let saved = serde_json::to_string(&recipes).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<Recipe>>(&saved).unwrap(),
            recipes
        );
        let bare = json!({"name": "b", "steps": [{"op": "base64_decode"}]});
        let bare: Recipe = serde_json::from_value(bare).unwrap();
        assert!(
            bare.steps[0].args.is_empty(),
            "a step's args default to none"
        );
    }

    #[test]
    fn groups_and_args() {
        use serde_json::json;
        assert_eq!(RECIPE_GROUPS[recipe_group("sha256_hex")], "Hash");
        assert_eq!(RECIPE_GROUPS[recipe_group("aes_cbc_encrypt")], "Crypto");
        assert_eq!(RECIPE_GROUPS[recipe_group("gzip_compress")], "Compress");
        assert_eq!(RECIPE_GROUPS[recipe_group("base58_decode")], "Decode");
        assert_eq!(RECIPE_GROUPS[recipe_group("url_encode")], "Encode");
        assert_eq!(RECIPE_GROUPS[recipe_group("regex_find")], "Regex");
        assert_eq!(recipe_label("base64_decode"), "Base64 decode");
        assert_eq!(recipe_label("base58_encode"), "base58_encode");
        let ops = recipe_ops();
        let op = |name: &str| *ops.iter().find(|o| o.name == name).expect(name);
        assert_eq!(op("base64_decode").label(), "Base64 decode");
        assert_eq!(op("base58_encode").label(), "base58_encode");
        assert_eq!(RECIPE_GROUPS[op("sha256_hex").group()], "Hash");
        assert_eq!(step_args(" k , iv").unwrap(), [json!("k"), json!("iv")]);
        assert_eq!(step_args(r#"["k", 16]"#).unwrap(), [json!("k"), json!(16)]);
        assert!(step_args("[1").is_err());
        assert!(step_args("").unwrap().is_empty());
    }

    #[test]
    fn codec_results() {
        use serde_json::json;
        assert_eq!(result_bytes(&json!("hello")).unwrap(), b"hello");
        assert_eq!(result_bytes(&json!({"$b64": "AAE="})).unwrap(), [0, 1]);
        assert!(result_bytes(&json!({"$b64": "!"})).is_err());
    }
}

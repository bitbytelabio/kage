//! The recipe codecs of hook scripts (`bake`, `unbake`, `smart_decode`) for Rust callers, and
//! the pieces a recipe editor needs: helper labels and menu groups, step arguments from typed
//! text or fields, saved recipes, and the bytes of a codec result.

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
/// empty.
pub fn param_value(kind: &str, text: &str, on: bool) -> Result<Option<Value>, String> {
    match kind {
        "bool" => Ok(Some(Value::Bool(on))),
        _ if text.trim().is_empty() => Ok(None),
        "int" => text
            .trim()
            .parse::<i64>()
            .map(|n| Some(Value::from(n)))
            .map_err(|_| format!("{text:?} is not a whole number")),
        "map" => serde_json::from_str::<Value>(text)
            .ok()
            .filter(Value::is_object)
            .map(Some)
            .ok_or_else(|| "a map is a JSON object: {\"k\": \"v\"}".to_owned()),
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
        match param_value(kind, text, *on).map_err(|e| format!("{name}: {e}"))? {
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
    if data.len() > MAX_DATA_BYTES {
        return Err("data over 1 MiB".into());
    }
    crate::bake::check_recipe(recipe, reverse)?;
    let steps = rhai::serde::to_dynamic(recipe).map_err(|e| format!("recipe: {e}"))?;
    let budget = BudgetGuard::enter(Some(Instant::now() + RECIPE_DEADLINE));
    let out = ENGINE.call_fn_with_options::<Dynamic>(
        CallFnOptions::new().eval_ast(false).rewind_scope(true),
        &mut Scope::new(),
        &RECIPE_AST,
        if reverse { "rev" } else { "fwd" },
        (Dynamic::from_blob(data.to_vec()), steps),
    );
    match budget.tripped() {
        Some(Tripped::Timeout) => return Err("timeout".into()),
        Some(Tripped::StepLimit) => return Err("step limit".into()),
        None => {}
    }
    let out = out.map_err(|e| e.to_string())?;
    if out.is_blob() {
        return Ok(out.cast::<rhai::Blob>());
    }
    match out.into_immutable_string() {
        Ok(s) => Ok(s.as_bytes().to_vec()),
        Err(t) => Err(format!("recipe returned {t}")),
    }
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
    let budget = BudgetGuard::enter(Some(Instant::now() + RECIPE_DEADLINE));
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
    if out.is_blob() {
        Ok(out.cast::<rhai::Blob>())
    } else if out.is_string() {
        Ok(out
            .into_immutable_string()
            .unwrap_or_default()
            .as_bytes()
            .to_vec())
    } else if out.is_unit() {
        Err("the script returned nothing".into())
    } else if out.is_map() || out.is_array() {
        serde_json::to_string_pretty(&json_of(&out))
            .map(String::into_bytes)
            .map_err(|e| e.to_string())
    } else {
        Ok(out.to_string().into_bytes())
    }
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
        assert_eq!(
            form_args(&[f("key", "bytes", "", false)], 1).unwrap_err(),
            "Fill key."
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

//! The recipe codecs of hook scripts (`bake`, `unbake`, `smart_decode`) for Rust callers.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use rhai::{AST, CallFnOptions, Dynamic, Scope};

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
}

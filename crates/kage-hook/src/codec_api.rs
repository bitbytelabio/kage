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

#[cfg(test)]
mod tests {
    use super::*;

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

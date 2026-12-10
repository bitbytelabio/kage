//! `codec.*`: the decoder of hook scripts as functions (smart decode, recipes).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::Cx;

/// The `data` argument as bytes, base64-decoded when `b64` is set.
fn input(a: &Args<'_>) -> Result<Vec<u8>, CallError> {
    let data = a.req_str("data")?;
    if a.bool("b64")? {
        STANDARD
            .decode(data.trim())
            .map_err(|e| CallError::usage(format!("data is not base64: {e}")))
    } else {
        Ok(data.into_bytes())
    }
}

/// Text when `bytes` is UTF-8 without NUL, else `{"$b64": …}`; plus whether it was binary.
fn output(bytes: Vec<u8>) -> (Value, bool) {
    if !bytes.contains(&0)
        && let Ok(text) = String::from_utf8(bytes.clone())
    {
        return (json!(text), false);
    }
    (json!({"$b64": STANDARD.encode(&bytes)}), true)
}

fn recipe_fn(
    r: &mut Registry<Cx>,
    name: &'static str,
    reverse: bool,
    doc: &'static str,
    example: &'static str,
) {
    r.register(
        FnDesc::new(name, Effect::Reads)
            .doc(doc)
            .arg("data", "string", "the input (text, or base64 with b64)")
            .arg(
                "recipe",
                "array",
                "helper names or [name, args…], as hook scripts' bake",
            )
            .opts(&[("b64", "bool", "data is base64")])
            .returns("map")
            .example(example),
        move |cx: Cx, v| {
            blocking(cx, move |_cx| {
                let a = Args::new(name, &v);
                let data = input(&a)?;
                let recipe = v.get("recipe").cloned().unwrap_or(Value::Null);
                if !recipe.is_array() {
                    return Err(CallError::usage("recipe must be an array"));
                }
                let out = kage_hook::codec_api::run_recipe(&data, &recipe, reverse)
                    .map_err(|e| CallError::usage(format!("{name}: {e}")))?;
                let (data, binary) = output(out);
                Ok(json!({"data": data, "binary": binary}))
            })
        },
    );
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("codec.decode", Effect::Reads)
            .doc("Smart decode: peels encoding layers (gzip, percent, HTML entities, unicode escapes, base64/base64url, hex, …; at most 8) and returns {data, recipe, binary}. `codec.bake(encoded, recipe)` with the reverse recipe re-encodes.")
            .arg("data", "string", "the input (text, or base64 with b64)")
            .opts(&[("b64", "bool", "data is base64")])
            .returns("map")
            .example(r#"codec.decode("JTNDYSUzRQ==")"#),
        |cx: Cx, v| {
            blocking(cx, move |_cx| {
                let a = Args::new("codec.decode", &v);
                let data = input(&a)?;
                if data.len() > 1 << 20 {
                    return Err(CallError::usage("data over 1 MiB"));
                }
                let (out, recipe) = kage_hook::codec_api::smart_decode(&data);
                let (data, binary) = output(out);
                Ok(json!({"data": data, "recipe": recipe, "binary": binary}))
            })
        },
    );
    recipe_fn(
        r,
        "codec.bake",
        false,
        "Pipes data through a recipe of hook codec helpers (base64_encode, url_encode, gzip_compress, hex_encode, …): {data, binary}.",
        r#"codec.bake("hi", ["base64_encode", "url_encode"])"#,
    );
    recipe_fn(
        r,
        "codec.unbake",
        true,
        "Runs a recipe backwards (each step's inverse, last step first): {data, binary}.",
        r#"codec.unbake("aGk%3D", ["base64_encode", "url_encode"])"#,
    );
}

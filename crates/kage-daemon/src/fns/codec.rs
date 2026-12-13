//! `codec.*`: the decoder of hook scripts as functions (smart decode, recipes).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use super::blocking;
use crate::daemon::Cx;

/// The `data` argument as bytes, base64-decoded when `b64` is set.
fn input(a: &Args<'_>) -> Result<Vec<u8>, CallError> {
    let data = a.req_text("data")?;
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
        FnDesc::new("codec.ops", Effect::Reads)
            .doc("The helpers a codec.bake / codec.unbake recipe may name: {items:[{name, data_arg, params:[{name, kind}], min_args}]}; params lists the step's arguments in call order (kind bytes, string, int, bool or map; `data` is the piped value), data_arg is the data's position among them (0 = first; keys, patterns and IVs come before it) and min_args the fewest it takes (later parameters are optional). A recipe step [name, args…] gives every parameter but data.")
            .returns("map"),
        |_cx: Cx, _v| async move {
            let items: Vec<Value> = kage_hook::codec_api::recipe_ops()
                .into_iter()
                .map(|o| {
                    let params: Vec<Value> = o.params.iter().map(|(n, k)| json!({"name": n, "kind": k})).collect();
                    json!({"name": o.name, "data_arg": o.data_arg, "params": params, "min_args": o.min_args})
                })
                .collect();
            Ok(json!({"meta": {"total": items.len()}, "items": items}))
        },
    );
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
    r.register(
        FnDesc::new("codec.script", Effect::Reads)
            .doc("Runs a Rhai transform on data in the hook sandbox: a script defining fn transform(input), or a body over input (text, or a blob when not UTF-8). Every hook codec helper is available (base64_decode, url_encode, jwt_decode, bake, hmac_sha256_hex, aes_*, …). Returns {data, binary}; 2 s at most.")
            .arg("script", "string", "Rhai source")
            .arg("data", "string", "the input (text, or base64 with b64)")
            .opts(&[("b64", "bool", "data is base64")])
            .returns("map")
            .example(r#"codec.script("input.to_upper()", "hi")"#),
        |cx: Cx, v| {
            blocking(cx, move |_cx| {
                let a = Args::new("codec.script", &v);
                let data = input(&a)?;
                let out = kage_hook::codec_api::run_script(&a.req_str("script")?, &data)
                    .map_err(|e| CallError::usage(format!("codec.script: {e}")))?;
                let (data, binary) = output(out);
                Ok(json!({"data": data, "binary": binary}))
            })
        },
    );
    r.register(
        FnDesc::new("codec.script_examples", Effect::Reads)
            .doc("Example Decoder scripts for codec.script: {items:[{name, source}]}.")
            .returns("map"),
        |_cx: Cx, _v| async move {
            let items: Vec<Value> = kage_hook::codec_api::SCRIPT_EXAMPLES
                .iter()
                .map(|(name, source)| json!({"name": name, "source": source}))
                .collect();
            Ok(json!({"items": items}))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ops_list_every_recipe_helper_with_its_data_position() {
        let ops = kage_hook::codec_api::recipe_ops();
        assert!(ops.len() >= 104, "{} ops", ops.len());
        let op = |n: &str| ops.iter().find(|o| o.name == n).copied().expect("listed");
        assert_eq!(op("base58_encode").data_arg, 0);
        assert_eq!(op("aes_cbc_encrypt").data_arg, 2);
        assert_eq!(
            op("aes_cbc_encrypt").params,
            &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")]
        );
        assert_eq!(
            (op("hex_encode").min_args, op("hex_encode").params.len()),
            (1, 2)
        );
    }

    #[test]
    fn empty_data_is_an_empty_input() {
        assert_eq!(
            input(&Args::new("codec.decode", &json!({"data": ""}))).expect("text"),
            b""
        );
        assert_eq!(
            input(&Args::new(
                "codec.decode",
                &json!({"data": "", "b64": true})
            ))
            .expect("base64"),
            b""
        );
    }
}

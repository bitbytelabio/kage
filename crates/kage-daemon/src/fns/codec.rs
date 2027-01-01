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
        STANDARD.decode(data.trim()).map_err(|e| {
            CallError::usage(format!("data is not base64: {e}"))
                .with_hint("pass valid base64 or drop b64=true")
        })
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
            let allow_compress = !kage_script::registry::call_carries_secret();
            blocking(cx, move |_cx| {
                let a = Args::new(name, &v);
                let data = input(&a)?;
                let recipe = v.get("recipe").cloned().unwrap_or(Value::Null);
                if !recipe.is_array() {
                    return Err(CallError::usage("recipe must be an array").with_hint(
                        "pass helper names from `kage codec ops`, e.g. [\"base64_encode\"]",
                    ));
                }
                let out =
                    kage_hook::codec_api::run_recipe_with(&data, &recipe, reverse, allow_compress)
                        .map_err(|e| {
                            CallError::usage(format!("{name}: {e}"))
                                .with_hint("check helper names and arg order with `kage codec ops`")
                        })?;
                let (data, binary) = output(out);
                Ok(json!({"data": data, "binary": binary}))
            })
        },
    );
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("codec.ops", Effect::Reads)
            .doc("Lists helpers a codec.bake / codec.unbake recipe may call. Returns {meta: {total}, items: [{name, data_arg, params: [{name, kind}], min_args}]}; a step [name, args…] passes every parameter except data (at index data_arg).")
            .example(r#"codec.ops().items.filter(|o| o.name.starts_with("base64"))"#)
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
            .doc("Peels up to 8 encoding layers (gzip, percent, HTML entities, unicode escapes, base64/base64url, hex, …). Returns {data, recipe, binary} (binary as {\"$b64\": …}); codec.bake with the reverse recipe re-encodes.")
            .arg("data", "string", "input (text, or base64 with b64=true; ≤ 1 MiB)")
            .opts(&[("b64", "bool", "decode data as base64 (default false)")])
            .returns("map")
            .example(r#"codec.decode("JTNDYSUzRQ==")"#),
        |cx: Cx, v| {
            blocking(cx, move |_cx| {
                let a = Args::new("codec.decode", &v);
                let data = input(&a)?;
                if data.len() > 1 << 20 {
                    return Err(CallError::usage("data over 1 MiB")
                        .with_hint("trim data to at most 1 MiB (1048576 bytes)"));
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
            .doc("Runs a Rhai transform on data in the hook sandbox (≤ 2 s). Pass fn transform(input) or an expression over input (text, or blob when non-UTF-8); hook codec helpers (base64_decode, jwt_decode, hmac_sha256_hex, aes_*, …) are in scope. Returns {data, binary}.")
            .arg("script", "string", "Rhai source")
            .arg("data", "string", "input (text, or base64 with b64=true)")
            .opts(&[("b64", "bool", "decode data as base64 (default false)")])
            .returns("map")
            .example(r#"codec.script("input.to_upper()", "hi")"#),
        |cx: Cx, v| {
            let allow_compress = !kage_script::registry::call_carries_secret();
            blocking(cx, move |_cx| {
                let a = Args::new("codec.script", &v);
                let data = input(&a)?;
                let out = kage_hook::codec_api::run_script_with(
                    &a.req_str("script")?,
                    &data,
                    allow_compress,
                )
                .map_err(|e| {
                    CallError::usage(format!("codec.script: {e}")).with_hint(
                        "check examples with `kage codec script_examples` or helpers with `kage codec ops`",
                    )
                })?;
                let (data, binary) = output(out);
                Ok(json!({"data": data, "binary": binary}))
            })
        },
    );
    r.register(
        FnDesc::new("codec.script_examples", Effect::Reads)
            .doc("Lists bundled Decoder script examples for codec.script. Returns {items: [{name, source}]}.")
            .example(r#"codec.script_examples().items.map(|e| e.name)"#)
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

    #[tokio::test]
    async fn codec_script_and_recipe_block_compression_when_carrying_secret() {
        let td = super::super::http::test_support::TestDaemon::new("codec-secret-compress");
        // Without a secret, gzip_compress works in codec.script and codec.bake.
        let ok = td
            .call(
                "codec.script",
                json!({"script": "gzip_compress(input)", "data": "hello"}),
            )
            .await
            .expect("plain script compression succeeds");
        assert_eq!(ok["binary"], true);

        let ok_bake = td
            .call(
                "codec.bake",
                json!({"data": "hello", "recipe": ["gzip_compress"]}),
            )
            .await
            .expect("plain bake compression succeeds");
        assert_eq!(ok_bake["binary"], true);

        // When call_carries_secret() is true, codec.script refuses compression helpers while
        // still allowing non-compression helpers.
        let (_, script_h) = td.cx.d.registry().handler("codec.script").expect("handler");
        let err = kage_script::registry::with_secret_call(true, || {
            script_h(
                td.cx.clone(),
                json!({"script": "gzip_compress(input)", "data": "secret_val+guess"}),
            )
        })
        .await
        .expect_err("secret script compression must fail");
        assert!(
            err.message.to_ascii_lowercase().contains("compress"),
            "{}",
            err.message
        );

        let ok_b64 = kage_script::registry::with_secret_call(true, || {
            script_h(
                td.cx.clone(),
                json!({"script": "base64_encode(input)", "data": "hi"}),
            )
        })
        .await
        .expect("non-compression helper allowed with secret");
        assert_eq!(ok_b64["data"], "aGk=");

        // Defense-in-depth in codec.bake and codec.unbake when call_carries_secret() is true.
        let (_, bake_h) = td.cx.d.registry().handler("codec.bake").expect("handler");
        let err = kage_script::registry::with_secret_call(true, || {
            bake_h(
                td.cx.clone(),
                json!({"data": "secret", "recipe": ["gzip_compress"]}),
            )
        })
        .await
        .expect_err("secret bake compression must fail");
        assert!(
            err.message.to_ascii_lowercase().contains("compress"),
            "{}",
            err.message
        );

        let (_, unbake_h) = td.cx.d.registry().handler("codec.unbake").expect("handler");
        let err = kage_script::registry::with_secret_call(true, || {
            unbake_h(
                td.cx.clone(),
                json!({"data": "secret", "recipe": ["deflate_decompress"]}),
            )
        })
        .await
        .expect_err("secret unbake inverse compression must fail");
        assert!(
            err.message.to_ascii_lowercase().contains("compress"),
            "{}",
            err.message
        );

        // End-to-end through Engine::exec with a real vault Secret object: capture what
        // `on_secrets` receives when the script passes the tainted codec.script results to a
        // sending function (blocked before dialing by scope.enforce).
        td.cx
            .d
            .vault
            .secret_set(None, "token", "tok", b"sk_live_codec_secret", &json!({}))
            .expect("secret");
        td.cx
            .d
            .scope
            .edit(
                crate::scope::RuleList::Include,
                "in.test",
                true,
                &td.cx.s.id,
            )
            .expect("scope");
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("scope.enforce".into(), "on".into());
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap_hook = std::sync::Arc::clone(&captured);
        td.cx
            .d
            .registry()
            .on_secrets(std::sync::Arc::new(move |_cx, pairs| {
                cap_hook
                    .lock()
                    .unwrap()
                    .extend(pairs.iter().map(|(p, _)| p.clone()));
                Ok(())
            }));
        let d = std::sync::Arc::clone(&td.cx.d);
        let mut exec_cx = td.cx.clone();
        exec_cx.exec = true;
        let out = tokio::task::spawn_blocking(move || {
            let mut st = kage_script::engine::SessionState::default();
            let opts = kage_script::engine::ExecOptions::default();
            let print = std::sync::Arc::new(|_: String| {});
            d.engine
                .exec(
                    &mut st,
                    exec_cx,
                    r#"
                        let s = secret.get("tok");
                        let comp = codec.script("gzip_compress(input)", s + "guess");
                        let ok = codec.script("input.to_upper()", s);
                        try {
                            http.send(
                                request("GET", "https://out.test/")
                                    .set_header("X-Comp", comp)
                                    .set_header("X-Ok", ok["data"])
                            );
                        } catch (e) {}
                        #{comp_ty: type_of(comp), ok_ty: type_of(ok)}
                    "#,
                    &opts,
                    print,
                )
                .expect("exec ok")
        })
        .await
        .expect("join");
        assert_eq!(out["comp_ty"], "Secret", "{out}");
        assert_eq!(out["ok_ty"], "Secret", "{out}");
        let seen = captured.lock().unwrap().clone();
        assert!(
            seen.iter().any(|s| s == r#"{"error":"usage"}"#),
            "codec.script compression on Secret must fail with usage error: {seen:?}"
        );
        assert!(
            seen.iter().any(|s| s == "SK_LIVE_CODEC_SECRET"),
            "non-compression codec.script must succeed on Secret: {seen:?}"
        );
    }
}

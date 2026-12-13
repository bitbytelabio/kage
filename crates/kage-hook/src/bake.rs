//! Recipes: `bake` pipes a value through named helpers, `unbake` runs a recipe backwards,
//! `smart_decode` finds one.

use std::borrow::Cow;
use std::cell::Cell;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use regex::Regex;
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, ImmutableString, Map, NativeCallContext};

use crate::codec::{html_decode, percent_decode, unicode_unescape};
use crate::compress::gzip_decompress;
use crate::stdlib::{BASE64_URL, Fallible, with_bytes};

/// Longest recipe; bounds the work of one native call.
pub(crate) const MAX_RECIPE_STEPS: usize = 64;
/// Largest `codec_api` recipe (approximate compact JSON size).
pub(crate) const MAX_RECIPE_BYTES: usize = 64 << 10;
/// Deepest `codec_api` recipe: the recipe, a step, an argument, its values.
const MAX_RECIPE_DEPTH: usize = 4;
/// Operations a `codec_api` recipe may run: pure, bounded data transforms. Hooks keep calling
/// any function (they can anyway); `bake`, `unbake`, `smart_decode`, `local_rpc`,
/// `random_bytes`, `unix_time`, `totp`, handle methods and Rhai built-ins are left out.
pub(crate) const RECIPE_OPS: &[(&str, &[(&str, &str)])] = &[
    ("as_string", &[("data", "string")]),
    ("to_blob", &[("data", "bytes")]),
    ("base64_encode", &[("data", "bytes")]),
    ("base64_decode", &[("data", "bytes")]),
    ("base64url_encode", &[("data", "bytes")]),
    ("base64url_decode", &[("data", "bytes")]),
    ("base32_encode", &[("data", "bytes")]),
    ("base32_decode", &[("data", "bytes")]),
    ("base32hex_encode", &[("data", "bytes")]),
    ("base32hex_decode", &[("data", "bytes")]),
    ("base58_encode", &[("data", "bytes")]),
    ("base58_decode", &[("data", "bytes")]),
    ("base62_encode", &[("data", "bytes")]),
    ("base62_decode", &[("data", "bytes")]),
    ("base85_encode", &[("data", "bytes")]),
    ("base85_decode", &[("data", "bytes")]),
    ("hex_encode", &[("data", "bytes"), ("sep", "string")]),
    ("hex_decode", &[("data", "bytes")]),
    ("binary_encode", &[("data", "bytes"), ("sep", "string")]),
    ("binary_decode", &[("data", "bytes")]),
    ("octal_encode", &[("data", "bytes"), ("sep", "string")]),
    ("octal_decode", &[("data", "bytes")]),
    ("decimal_encode", &[("data", "bytes"), ("sep", "string")]),
    ("decimal_decode", &[("data", "bytes")]),
    ("url_encode", &[("data", "bytes")]),
    ("url_decode", &[("data", "bytes")]),
    ("url_encode_all", &[("data", "bytes")]),
    ("percent_encode", &[("data", "bytes")]),
    ("percent_decode", &[("data", "bytes")]),
    ("query_parse", &[("data", "bytes")]),
    ("query_encode", &[("data", "map")]),
    ("html_encode", &[("data", "bytes")]),
    (
        "html_encode_all",
        &[("data", "bytes"), ("format", "string")],
    ),
    ("html_decode", &[("data", "bytes")]),
    ("unicode_escape", &[("data", "bytes"), ("prefix", "string")]),
    (
        "unicode_escape_all",
        &[("data", "bytes"), ("prefix", "string")],
    ),
    ("unicode_unescape", &[("data", "bytes")]),
    ("string_escape", &[("data", "bytes")]),
    ("string_unescape", &[("data", "bytes")]),
    ("punycode_encode", &[("data", "bytes")]),
    ("punycode_decode", &[("data", "bytes")]),
    ("text_encode", &[("data", "bytes"), ("charset", "string")]),
    ("text_decode", &[("data", "bytes"), ("charset", "string")]),
    ("rot13", &[("data", "bytes")]),
    ("rot47", &[("data", "bytes")]),
    ("json_encode", &[("data", "bytes")]),
    ("json_decode", &[("data", "bytes")]),
    ("jwt_decode", &[("data", "bytes")]),
    ("protobuf_decode_raw", &[("data", "bytes")]),
    ("protobuf_encode_raw", &[("data", "map")]),
    ("gzip_compress", &[("data", "bytes")]),
    ("gzip_decompress", &[("data", "bytes")]),
    ("zlib_compress", &[("data", "bytes")]),
    ("zlib_decompress", &[("data", "bytes")]),
    ("deflate_compress", &[("data", "bytes")]),
    ("deflate_decompress", &[("data", "bytes")]),
    ("zstd_compress", &[("data", "bytes")]),
    ("zstd_decompress", &[("data", "bytes")]),
    ("brotli_decompress", &[("data", "bytes")]),
    ("md5", &[("data", "bytes")]),
    ("md5_hex", &[("data", "bytes")]),
    ("sha1", &[("data", "bytes")]),
    ("sha1_hex", &[("data", "bytes")]),
    ("sha256", &[("data", "bytes")]),
    ("sha256_hex", &[("data", "bytes")]),
    ("sha512", &[("data", "bytes")]),
    ("sha512_hex", &[("data", "bytes")]),
    ("hash", &[("data", "bytes"), ("alg", "string")]),
    ("hmac_sha1", &[("key", "bytes"), ("data", "bytes")]),
    ("hmac_sha1_hex", &[("key", "bytes"), ("data", "bytes")]),
    ("hmac_sha256", &[("key", "bytes"), ("data", "bytes")]),
    ("hmac_sha256_hex", &[("key", "bytes"), ("data", "bytes")]),
    ("hmac_sha512", &[("key", "bytes"), ("data", "bytes")]),
    ("hmac_sha512_hex", &[("key", "bytes"), ("data", "bytes")]),
    (
        "hmac",
        &[("key", "bytes"), ("data", "bytes"), ("alg", "string")],
    ),
    (
        "hkdf",
        &[
            ("data", "bytes"),
            ("salt", "bytes"),
            ("info", "bytes"),
            ("len", "int"),
            ("alg", "string"),
        ],
    ),
    (
        "aes_gcm_encrypt",
        &[
            ("key", "bytes"),
            ("nonce", "bytes"),
            ("data", "bytes"),
            ("aad", "bytes"),
        ],
    ),
    (
        "aes_gcm_decrypt",
        &[
            ("key", "bytes"),
            ("nonce", "bytes"),
            ("data", "bytes"),
            ("aad", "bytes"),
        ],
    ),
    (
        "aes_cbc_encrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    (
        "aes_cbc_decrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    ("aes_ecb_encrypt", &[("key", "bytes"), ("data", "bytes")]),
    ("aes_ecb_decrypt", &[("key", "bytes"), ("data", "bytes")]),
    (
        "aes_ctr_encrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    (
        "aes_ctr_decrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    (
        "aes_cfb_encrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    (
        "aes_cfb_decrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    (
        "des_cbc_encrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    (
        "des_cbc_decrypt",
        &[("key", "bytes"), ("iv", "bytes"), ("data", "bytes")],
    ),
    ("des_ecb_encrypt", &[("key", "bytes"), ("data", "bytes")]),
    ("des_ecb_decrypt", &[("key", "bytes"), ("data", "bytes")]),
    (
        "chacha20_poly1305_encrypt",
        &[
            ("key", "bytes"),
            ("nonce", "bytes"),
            ("data", "bytes"),
            ("aad", "bytes"),
        ],
    ),
    (
        "chacha20_poly1305_decrypt",
        &[
            ("key", "bytes"),
            ("nonce", "bytes"),
            ("data", "bytes"),
            ("aad", "bytes"),
        ],
    ),
    ("rc4", &[("key", "bytes"), ("data", "bytes")]),
    ("xor", &[("key", "bytes"), ("data", "bytes")]),
    (
        "rsa_encrypt",
        &[("key", "bytes"), ("data", "bytes"), ("opts", "map")],
    ),
    (
        "rsa_verify",
        &[
            ("key", "bytes"),
            ("data", "bytes"),
            ("sig", "bytes"),
            ("opts", "map"),
        ],
    ),
    (
        "ecdsa_sign",
        &[("key", "bytes"), ("data", "bytes"), ("opts", "map")],
    ),
    ("ed25519_sign", &[("key", "bytes"), ("data", "bytes")]),
    (
        "jwt_sign",
        &[("data", "map"), ("payload", "map"), ("key", "bytes")],
    ),
    (
        "regex_is_match",
        &[("pattern", "string"), ("data", "string")],
    ),
    ("regex_find", &[("pattern", "string"), ("data", "string")]),
    (
        "regex_find_all",
        &[("pattern", "string"), ("data", "string")],
    ),
    (
        "regex_captures_all",
        &[("pattern", "string"), ("data", "string")],
    ),
    (
        "regex_replace_all",
        &[
            ("pattern", "string"),
            ("data", "string"),
            ("replacement", "string"),
        ],
    ),
];

/// Recipe helpers that also take fewer arguments than [`RECIPE_OPS`] lists: (name, least).
pub(crate) const MIN_ARGS: &[(&str, usize)] = &[
    ("hex_encode", 1),
    ("binary_encode", 1),
    ("octal_encode", 1),
    ("decimal_encode", 1),
    ("html_encode_all", 1),
    ("unicode_escape", 1),
    ("unicode_escape_all", 1),
    ("hkdf", 4),
    ("rsa_encrypt", 2),
    ("rsa_verify", 3),
    ("ecdsa_sign", 2),
];

/// Charges `v`'s approximate compact JSON size against `left`, refusing nesting past
/// [`MAX_RECIPE_DEPTH`].
fn charge(v: &serde_json::Value, depth: usize, left: &mut usize) -> Result<(), String> {
    use serde_json::Value;
    if depth > MAX_RECIPE_DEPTH {
        return Err(format!("recipe nested deeper than {MAX_RECIPE_DEPTH}"));
    }
    let cost = match v {
        Value::String(s) => s.len() + 2,
        Value::Array(a) => 2 + a.len(),
        Value::Object(o) => 2 + o.keys().map(|k| k.len() + 3).sum::<usize>(),
        _ => 8,
    };
    *left = left
        .checked_sub(cost)
        .ok_or_else(|| "recipe over 64 KiB".to_owned())?;
    match v {
        Value::Array(a) => a.iter().try_for_each(|c| charge(c, depth + 1, left)),
        Value::Object(o) => o.values().try_for_each(|c| charge(c, depth + 1, left)),
        _ => Ok(()),
    }
}

/// Checks a `codec_api` recipe before it becomes a script value: shape, size, depth, and only
/// [`RECIPE_OPS`] (and their inverses when `reverse`).
pub(crate) fn check_recipe(recipe: &serde_json::Value, reverse: bool) -> Result<(), String> {
    let steps = recipe.as_array().ok_or("recipe must be an array")?;
    if steps.len() > MAX_RECIPE_STEPS {
        return Err(format!("recipe exceeds {MAX_RECIPE_STEPS} steps"));
    }
    let mut left = MAX_RECIPE_BYTES;
    charge(recipe, 1, &mut left)?;
    for (i, step) in steps.iter().enumerate() {
        let n = i + 1;
        let Some(name) = step
            .as_str()
            .or_else(|| step.get(0).and_then(|v| v.as_str()))
        else {
            continue;
        };
        if !is_recipe_op(name) {
            return Err(format!("step {n}: {name} is not a recipe operation"));
        }
        if reverse
            && let Some((inv, _)) = inverse(name)
            && !is_recipe_op(&inv)
        {
            return Err(format!("step {n}: {inv} is not a recipe operation"));
        }
    }
    Ok(())
}
/// Most encoding layers `smart_decode` peels.
pub(crate) const SMART_MAX_LAYERS: usize = 8;

/// Whether `name` is a [`RECIPE_OPS`] helper.
pub(crate) fn is_recipe_op(name: &str) -> bool {
    RECIPE_OPS.iter().any(|(n, _)| *n == name)
}

/// The data argument's position for helper `name`: where `data` is among its
/// [`RECIPE_OPS`] parameters (keys, patterns and IVs come first); `local_rpc(method, data)`
/// takes it second; other helpers first.
pub(crate) fn data_arg(name: &str) -> usize {
    if name == "local_rpc" {
        return 1;
    }
    RECIPE_OPS
        .iter()
        .find(|(n, _)| *n == name)
        .and_then(|(_, params)| params.iter().position(|(p, _)| *p == "data"))
        .unwrap_or(0)
}

/// Inverses whose arguments do not apply to the inverse (a separator, a prefix, a format).
const INVERSE_DROP_ARGS: &[(&str, &str)] = &[
    ("hex_encode", "hex_decode"),
    ("binary_encode", "binary_decode"),
    ("octal_encode", "octal_decode"),
    ("decimal_encode", "decimal_decode"),
    ("html_encode_all", "html_decode"),
    ("url_encode_all", "percent_decode"),
    ("unicode_escape", "unicode_unescape"),
    ("unicode_escape_all", "unicode_unescape"),
];

/// Inverses that take the same arguments.
const INVERSE_KEEP_ARGS: &[(&str, &str)] = &[
    ("query_parse", "query_encode"),
    ("query_encode", "query_parse"),
    ("as_string", "to_blob"),
    ("to_blob", "as_string"),
    ("rot13", "rot13"),
    ("rot47", "rot47"),
    ("xor", "xor"),
    ("rc4", "rc4"),
    ("protobuf_decode_raw", "protobuf_encode_raw"),
    ("protobuf_encode_raw", "protobuf_decode_raw"),
];

/// Name suffixes swapped to invert any other step, arguments kept.
const INVERSE_SUFFIXES: &[(&str, &str)] = &[
    ("_encode", "_decode"),
    ("_decode", "_encode"),
    ("_encrypt", "_decrypt"),
    ("_decrypt", "_encrypt"),
    ("_compress", "_decompress"),
    ("_decompress", "_compress"),
    ("_escape", "_unescape"),
    ("_unescape", "_escape"),
];

static HTML_ENTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
        .expect("valid regex")
});

static UNICODE_ESCAPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\\u|%u)[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]{1,6}\}").expect("valid regex")
});

pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn("bake", bake)
        .register_fn("unbake", unbake)
        .register_fn("smart_decode", smart_decode)
        // Identities, so conversion steps accept a value that already has the target type.
        .register_fn("as_string", |s: ImmutableString| s)
        .register_fn("to_blob", |b: Blob| b);
}

/// One parsed recipe step.
struct Step {
    /// 1-based position in the recipe.
    n: usize,
    name: ImmutableString,
    args: Array,
}

thread_local! {
    /// Set while a recipe runs on this thread.
    static IN_RECIPE: Cell<bool> = const { Cell::new(false) };
}

/// Marks a running recipe; cleared on drop, so an error clears it too.
struct RecipeGuard;

impl RecipeGuard {
    /// Fails when a recipe is already running: a step that runs a recipe (directly or through
    /// a script function) would nest without bound.
    fn enter(func: &str) -> Fallible<Self> {
        if IN_RECIPE.with(|f| f.replace(true)) {
            return Err(format!("{func}: recipes cannot nest").into());
        }
        Ok(Self)
    }
}

impl Drop for RecipeGuard {
    fn drop(&mut self) {
        IN_RECIPE.with(|f| f.set(false));
    }
}

/// Ensures a recipe value (maps and arrays included) does not exceed `MAX_DATA_BYTES` (native
/// calls bypass Rhai's own cap).
fn check_value_size(value: &Dynamic) -> Fallible<()> {
    crate::stdlib::check_shape(value, "bake").map_err(|_| crate::codec::too_large())
}

fn bake(ctx: NativeCallContext, data: Dynamic, recipe: Array) -> Fallible<Dynamic> {
    let _guard = RecipeGuard::enter("bake")?;
    check_value_size(&data)?;
    let mut value = data;
    for step in parse_recipe(recipe, "bake")? {
        if crate::engine::past_deadline() {
            return Err("bake: timeout".into());
        }
        value = call_step(&ctx, "bake", step.n, &step.name, step.args, value)?;
        check_value_size(&value)?;
    }
    Ok(value)
}

fn unbake(ctx: NativeCallContext, data: Dynamic, recipe: Array) -> Fallible<Dynamic> {
    let _guard = RecipeGuard::enter("unbake")?;
    check_value_size(&data)?;
    let mut value = data;
    for step in parse_recipe(recipe, "unbake")?.into_iter().rev() {
        let Some((name, keep_args)) = inverse(&step.name) else {
            return Err(format!("unbake: step {} ({}) has no inverse", step.n, step.name).into());
        };
        let args = if keep_args { step.args } else { Array::new() };
        if crate::engine::past_deadline() {
            return Err("unbake: timeout".into());
        }
        value = call_step(&ctx, "unbake", step.n, &name, args, value)?;
        check_value_size(&value)?;
    }
    Ok(value)
}

fn parse_recipe(recipe: Array, func: &str) -> Fallible<Vec<Step>> {
    if recipe.len() > MAX_RECIPE_STEPS {
        return Err(format!("{func}: recipe exceeds {MAX_RECIPE_STEPS} steps").into());
    }
    recipe
        .into_iter()
        .enumerate()
        .map(|(i, step)| parse_step(step, i + 1, func))
        .collect()
}

/// Parses `"name"` or `["name", args...]`.
fn parse_step(step: Dynamic, n: usize, func: &str) -> Fallible<Step> {
    let bad = || -> Box<EvalAltResult> {
        format!("{func}: step {n}: expected \"name\" or [\"name\", args...]").into()
    };
    if step.is_string() {
        let name = step.into_immutable_string().map_err(|_| bad())?;
        return Ok(Step {
            n,
            name,
            args: Array::new(),
        });
    }
    let mut args = step.into_array().map_err(|_| bad())?;
    if args.first().is_none_or(|first| !first.is_string()) {
        return Err(bad());
    }
    let name = args.remove(0).into_immutable_string().map_err(|_| bad())?;
    Ok(Step { n, name, args })
}

/// Calls `name` with `value` inserted into `args` at the helper's data position.
fn call_step(
    ctx: &NativeCallContext,
    func: &str,
    n: usize,
    name: &str,
    mut args: Array,
    value: Dynamic,
) -> Fallible<Dynamic> {
    let pos = data_arg(name);
    if args.len() < pos {
        return Err(
            format!("{func}: step {n} ({name}): expected at least {pos} argument(s)").into(),
        );
    }
    args.insert(pos, value);
    let mut refs: Vec<&mut Dynamic> = args.iter_mut().collect();
    ctx.call_fn_raw(name, false, false, &mut refs)
        .map_err(|err| match *err {
            EvalAltResult::ErrorRuntime(value, _) => {
                format!("{func}: step {n} ({name}): {value}").into()
            }
            EvalAltResult::ErrorFunctionNotFound(sig, _) => {
                format!("{func}: step {n}: unknown operation {sig}").into()
            }
            // Limit errors keep their variant so the run still fails with the matching class.
            _ => err,
        })
}

/// The step undoing `name`, and whether it takes the same arguments.
fn inverse(name: &str) -> Option<(Cow<'static, str>, bool)> {
    let lookup = |table: &[(&str, &'static str)]| {
        table
            .iter()
            .find(|(from, _)| *from == name)
            .map(|&(_, to)| Cow::Borrowed(to))
    };
    if let Some(inv) = lookup(INVERSE_DROP_ARGS) {
        return Some((inv, false));
    }
    if let Some(inv) = lookup(INVERSE_KEEP_ARGS) {
        return Some((inv, true));
    }
    INVERSE_SUFFIXES.iter().find_map(|(from, to)| {
        name.strip_suffix(from)
            .map(|stem| (Cow::Owned(format!("{stem}{to}")), true))
    })
}

fn smart_decode(data: Dynamic) -> Fallible<Map> {
    let (bytes, steps) = with_bytes(&data, "smart_decode", crate::codec_api::smart_decode)?;
    let recipe: Array = steps.into_iter().map(Dynamic::from).collect();
    let data = match String::from_utf8(bytes) {
        Ok(text) => text.into(),
        Err(e) => Dynamic::from_blob(e.into_bytes()),
    };
    let mut out = Map::new();
    out.insert("data".into(), data);
    out.insert("recipe".into(), Dynamic::from_array(recipe));
    Ok(out)
}

/// Decodes the outermost layer of `bytes` with the first detector that fires.
pub(crate) fn peel(bytes: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    if bytes.starts_with(&[0x1f, 0x8b])
        && let Ok(out) = gzip_decompress(bytes)
    {
        return Some(("gzip_decompress", out));
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let has_escape = bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
    if has_escape && let Ok(out) = percent_decode(bytes, false, "percent_decode") {
        return Some(("percent_decode", out));
    }
    if HTML_ENTITY.is_match(text) {
        let out = html_decode(text);
        if out != text {
            return Some(("html_decode", out.into_bytes()));
        }
    }
    if UNICODE_ESCAPE.is_match(text) {
        let out = unicode_unescape(text);
        if out != text {
            return Some(("unicode_unescape", out.into_bytes()));
        }
    }
    let len = text.len();
    if len >= 8
        && len.is_multiple_of(2)
        && bytes.iter().all(u8::is_ascii_hexdigit)
        && let Ok(out) = hex::decode(bytes)
        && plausible(&out)
    {
        return Some(("hex_decode", out));
    }
    let body = text.trim_end_matches('=');
    if len >= 8
        && len.is_multiple_of(4)
        && len - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && let Ok(out) = STANDARD.decode(bytes)
        && plausible(&out)
    {
        return Some(("base64_decode", out));
    }
    if len >= 8
        && len % 4 != 1
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && let Ok(out) = BASE64_URL.decode(bytes)
        && plausible(&out)
    {
        return Some(("base64url_decode", out));
    }
    None
}

/// Whether a decoded layer looks like data rather than noise: gzip, or text without control
/// characters other than TAB, LF and CR.
fn plausible(out: &[u8]) -> bool {
    if out.is_empty() {
        return false;
    }
    out.starts_with(&[0x1f, 0x8b])
        || std::str::from_utf8(out).is_ok_and(|s| {
            !s.chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        })
}

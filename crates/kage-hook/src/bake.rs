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
const MAX_RECIPE_STEPS: usize = 64;
/// Most encoding layers `smart_decode` peels.
pub(crate) const SMART_MAX_LAYERS: usize = 8;

/// Position of the data argument for helpers that do not take it first.
const DATA_ARG: &[(&str, usize)] = &[
    ("regex_is_match", 1),
    ("regex_find", 1),
    ("regex_find_all", 1),
    ("regex_captures_all", 1),
    ("regex_replace_all", 1),
    ("hmac_sha1", 1),
    ("hmac_sha1_hex", 1),
    ("hmac_sha256", 1),
    ("hmac_sha256_hex", 1),
    ("hmac_sha512", 1),
    ("hmac_sha512_hex", 1),
    ("hmac", 1),
    ("aes_ecb_encrypt", 1),
    ("aes_ecb_decrypt", 1),
    ("des_ecb_encrypt", 1),
    ("des_ecb_decrypt", 1),
    ("rc4", 1),
    ("xor", 1),
    ("rsa_encrypt", 1),
    ("rsa_verify", 1),
    ("ecdsa_sign", 1),
    ("ed25519_sign", 1),
    ("local_rpc", 1),
    ("aes_cbc_encrypt", 2),
    ("aes_cbc_decrypt", 2),
    ("aes_ctr_encrypt", 2),
    ("aes_ctr_decrypt", 2),
    ("aes_cfb_encrypt", 2),
    ("aes_cfb_decrypt", 2),
    ("des_cbc_encrypt", 2),
    ("des_cbc_decrypt", 2),
    ("aes_gcm_encrypt", 2),
    ("aes_gcm_decrypt", 2),
    ("chacha20_poly1305_encrypt", 2),
    ("chacha20_poly1305_decrypt", 2),
];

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

fn bake(ctx: NativeCallContext, data: Dynamic, recipe: Array) -> Fallible<Dynamic> {
    let _guard = RecipeGuard::enter("bake")?;
    let mut value = data;
    for step in parse_recipe(recipe, "bake")? {
        value = call_step(&ctx, "bake", step.n, &step.name, step.args, value)?;
    }
    Ok(value)
}

fn unbake(ctx: NativeCallContext, data: Dynamic, recipe: Array) -> Fallible<Dynamic> {
    let _guard = RecipeGuard::enter("unbake")?;
    let mut value = data;
    for step in parse_recipe(recipe, "unbake")?.into_iter().rev() {
        let Some((name, keep_args)) = inverse(&step.name) else {
            return Err(format!("unbake: step {} ({}) has no inverse", step.n, step.name).into());
        };
        let args = if keep_args { step.args } else { Array::new() };
        value = call_step(&ctx, "unbake", step.n, &name, args, value)?;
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
    let pos = DATA_ARG
        .iter()
        .find(|(f, _)| *f == name)
        .map_or(0, |&(_, p)| p);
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

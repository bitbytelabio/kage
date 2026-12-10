//! Tamper hooks: operator-written [Rhai](https://rhai.rs) scripts that rewrite a proxied request
//! or response.
//!
//! A request hook defines `fn on_request(req)`; a response hook defines
//! `fn on_response(req, resp)`. Only function definitions are kept from a source; top-level
//! statements never run. A hook fails by throwing (`throw "reason"`); its return value is
//! ignored.
//!
//! Scripts see `req` and `resp` as handles:
//!
//! - `req.scheme`, `req.host`, `req.port` (read-only), `req.method`, `req.path`,
//!   `req.raw_query`, `req.body` (BLOB), `req.body_text`, and `req.headers` (a snapshot map of
//!   name to array of values);
//! - `resp.status`, `resp.body`, `resp.body_text`, `resp.headers`;
//! - on both, `get_header(name)` (the first value, or `()`), `header_values(name)`,
//!   `set_header(name, value)`, `add_header(name, value)` and `del_header(name)`. Lookups ignore
//!   case; written names are Title-Cased.
//!
//! The request is read-only in the response phase. A forbidden write throws, and fails the run
//! with [`RunError::ForbiddenMutation`] even when the script catches it.
//!
//! Besides Rhai's standard functions, scripts can call `regex_is_match`, `regex_find`,
//! `regex_find_all`, `regex_captures_all`, `regex_replace_all`, `json_encode`, `json_decode`,
//! `base64_encode`, `base64_decode`, `base64url_encode`, `base64url_decode`, `hex_encode`,
//! `hex_decode`, `url_encode`, `url_decode`, `query_parse`, `query_encode`, `sha256`,
//! `sha256_hex`, `hmac_sha256`, `hmac_sha256_hex`, `md5`, `md5_hex`, `sha1`, `sha1_hex`,
//! `sha512`, `sha512_hex`, `hmac_sha1`, `hmac_sha1_hex`, `hmac_sha512`, `hmac_sha512_hex`,
//! `aes_gcm_encrypt`, `aes_gcm_decrypt`, `aes_cbc_encrypt`, `aes_cbc_decrypt`, `random_bytes`,
//! `base32_encode`, `base32_decode`, `unix_time`, `totp`, `jwt_decode` and `jwt_sign`.
//! Codec helpers (`binary_*`, `octal_*`, `decimal_*`, `base32hex_*`, `base58_*`, `base62_*`,
//! `base85_*`, `url_encode_all`, `percent_*`, `html_*`, `unicode_*`, `string_*`, `punycode_*`,
//! `text_encode`, `text_decode`, `rot13`, `rot47`), compression (`gzip_*`, `zlib_*`,
//! `deflate_*`, `zstd_*`, `brotli_decompress`), `hash`, `hmac`, `aes_ecb_*`, `aes_ctr_*`,
//! `aes_cfb_*`, `des_cbc_*`, `des_ecb_*`, `rc4` and `xor` take a string or BLOB. `bake` pipes a
//! value through a recipe of helper names, `unbake` runs a recipe backwards, and `smart_decode`
//! peels encoding layers and returns the recipe it used.
//!
//! Every run is bounded: 100 000 operations, 32 call levels, 1 MiB per string or BLOB, 1 000 map
//! entries, 256 variables, and the caller's deadline.

#![forbid(unsafe_code)]

mod bake;
mod codec;
pub mod codec_api;
mod compress;
mod crypto;
mod engine;
mod error;
mod filter;
mod handles;
mod message;
mod program;
mod stdlib;
#[cfg(test)]
mod tests;

pub use error::{CompileError, RunError};
pub use filter::{Filter, FilterInput};
pub use message::{Headers, Request, Response, WsMessage};
pub use program::{MAX_SOURCE_BYTES, Phase, Program};

/// Registers the helper functions hooks get besides Rhai's own (`regex_*` including
/// `regex_captures_all`, `json_*`,
/// `base64*`, `hex_*`, `url_*`, `query_*`, `sha256*`, `hmac_sha256*`, `md5*`, `sha1*`,
/// `sha512*`, `hmac_sha1*`, `hmac_sha512*`, `aes_gcm_*`, `aes_cbc_*`, `random_bytes`, `base32_*`,
/// `unix_time`, `totp`, `jwt_decode`, `jwt_sign`, the codec, compression, `hash`, `hmac` and
/// cipher helpers, `bake`, `unbake`, `smart_decode`) on another engine.
pub fn register_stdlib(engine: &mut rhai::Engine) {
    stdlib::register(engine)
}

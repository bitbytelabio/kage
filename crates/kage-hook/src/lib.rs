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
//! `sha256_hex`, `hmac_sha256` and `hmac_sha256_hex`.
//!
//! Every run is bounded: 100 000 operations, 32 call levels, 1 MiB per string or BLOB, 1 000 map
//! entries, 256 variables, and the caller's deadline.

#![forbid(unsafe_code)]

mod engine;
mod error;
mod handles;
mod message;
mod program;
mod stdlib;
#[cfg(test)]
mod tests;

pub use error::{CompileError, RunError};
pub use message::{Headers, Request, Response};
pub use program::{MAX_SOURCE_BYTES, Phase, Program};

/// Registers the helper functions hooks get besides Rhai's own (`regex_*` including
/// `regex_captures_all`, `json_*`,
/// `base64*`, `hex_*`, `url_*`, `query_*`, `sha256*`, `hmac_sha256*`) on another engine.
pub fn register_stdlib(engine: &mut rhai::Engine) {
    stdlib::register(engine)
}

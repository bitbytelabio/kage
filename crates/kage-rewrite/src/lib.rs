//! The capture proxy's rewrite rules: the rule model, its validation, an immutable compiled
//! snapshot ([`Set`]), and the transformation of one request or one response ([`Set::apply`]).
//! It depends on neither the proxy, the traffic index nor the database.
//!
//! Rules fail open and are not a security control: a rule that errors leaves the message as it
//! was.
//!
//! User patterns compile with the `regex` crate's syntax and match bytes. Header keys are
//! canonicalized by [`kage_http::canonical_key`], the request URL is the `http::Uri` the
//! proxy received (path and query rewritten byte for byte) and the rule snapshot is JSON.
//! Header values and bodies are bytes. A request without a URL has the default target `/`.
//!
//! [`form`] maps rules of the common shape to and from an editable form.

#![forbid(unsafe_code)]

mod engine;
mod error;
pub mod form;
mod matcher;
mod rule;
mod set;
mod trace;

pub use engine::{
    ApplyResult, FIELD_RESPONSE, FIELD_TARGET, Header, Input, IsBinary, Request, Response,
    header_get, header_values, request_uri, with_path_and_query,
};
pub use error::{ActionError, Error, PatternError, Result};
pub use matcher::{CompiledMatchers, body_allowed, compile_matchers, parse_path_query};
pub use rule::{
    ACTION_ADD_HEADER, ACTION_DELETE_HEADER, ACTION_REPLACE_BODY, ACTION_REPLACE_FIRST_LINE,
    ACTION_REPLACE_HEADER, ACTION_REPLACE_STATUS_LINE, ACTION_REPLACE_URL, ACTION_RESPOND,
    ACTION_SET_BODY, ACTION_SET_HEADER, ACTION_SET_METHOD, ACTION_SET_PATH_QUERY,
    ACTION_SET_STATUS, ACTION_SET_TARGET, Action, HeaderMatcher, MAX_BODY_SIZE, MAX_EXPANSION,
    MAX_PATTERN_SIZE, MAX_RESPOND_BODY, MAX_VALUE_SIZE, Matchers, PHASE_REQUEST, PHASE_RESPONSE,
    PHASE_WS_MESSAGE, RewriteRule, has_connection_header, header_target, header_value,
    is_valid_token, validate,
};
pub use set::{ErrorLog, LastError, Options, Set, WsEditor, WsRewrite};
pub use trace::{
    ACTION_DROP, ACTION_EDIT, ERR_CLASS_EXPANSION, ERR_CLASS_INVALID_STATUS, ERR_CLASS_INVALID_URL,
    ERR_CLASS_PANIC, ERR_CLASS_TRANSPORT, OUTCOME_APPLIED, OUTCOME_ERROR, OUTCOME_SKIPPED,
    REASON_BINARY, REASON_BODY_TOO_LARGE, REASON_CONNECTION_HEADER, REASON_CONTENT_ENCODING,
    REASON_NO_BODY_ALLOWED, REASON_STREAM, SOURCE_KIND_GUARD, SOURCE_KIND_HOOK,
    SOURCE_KIND_INTERCEPT, SOURCE_KIND_RULE, TraceLine, fingerprint, sha256_hex, snapshot_name,
};

#[cfg(test)]
mod tests;

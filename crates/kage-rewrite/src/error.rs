//! Errors of `kage-rewrite`.
//!
//! The texts are shown to the user who saves a rule, so each names the offending field or action.

use crate::rule::MAX_VALUE_SIZE;

/// The first reason a rewrite rule cannot be saved or loaded. No text contains an action value.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Pattern(#[from] PatternError),
    #[error("name cannot be empty")]
    EmptyName,
    #[error("phase must be request, response or ws_message")]
    InvalidPhase,
    #[error("status, resp_headers and resp_body_regex are response-phase matchers")]
    ResponseMatcherInRequestPhase,
    #[error("ws_message rules match methods, host, url_regex, headers, scope and direction only")]
    WsMatchers,
    #[error("scope must be in or out")]
    InvalidScope,
    #[error("direction applies to ws_message rules only")]
    DirectionOutsideWs,
    #[error("direction must be c2s or s2c")]
    InvalidDirection,
    #[error("methods: invalid method")]
    InvalidMethodMatcher,
    #[error("host: use an exact host name or a suffix glob such as *.example.com")]
    InvalidHostMatcher,
    #[error("host: a host name without port is expected")]
    HostMatcherWithPort,
    /// A status matcher is neither a code nor a class; holds the matcher as written.
    #[error("status: {0:?} is neither a code (404) nor a class (4xx)")]
    InvalidStatusMatcher(String),
    /// A header matcher names no valid header.
    #[error("{field}: invalid header name")]
    InvalidHeaderMatcher {
        /// The matcher list, `headers` or `resp_headers`.
        field: &'static str,
    },
    #[error("a rule needs at least one action")]
    NoActions,
    /// An action is invalid.
    #[error("action {index} ({typ}): {source}")]
    Action {
        /// The 1-based position of the action in the rule.
        index: usize,
        /// The action type as written.
        typ: String,
        #[source]
        source: ActionError,
    },
}

/// A rule pattern that cannot be used.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum PatternError {
    /// The pattern does not compile.
    #[error("{field}: {source}")]
    InvalidRegex {
        /// The rule field holding the pattern.
        field: &'static str,
        #[source]
        source: regex::Error,
    },
    /// The pattern exceeds the size limit.
    #[error("{field}: pattern longer than {max} bytes")]
    TooLong {
        /// The rule field holding the pattern.
        field: &'static str,
        /// The limit in bytes.
        max: usize,
    },
}

/// Why one action of a rule is invalid.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ActionError {
    #[error(transparent)]
    Pattern(#[from] PatternError),
    #[error("value longer than {} bytes", MAX_VALUE_SIZE)]
    ValueTooLong,
    #[error("request-phase action")]
    RequestPhaseOnly,
    #[error("response-phase action")]
    ResponsePhaseOnly,
    #[error("only replace_body and set_body apply to ws_message rules")]
    NotInWsPhase,
    #[error("value must be an HTTP method other than CONNECT")]
    InvalidMethod,
    #[error("value must start with / and be a valid request URI")]
    InvalidPathQuery,
    #[error("regex cannot be empty")]
    EmptyRegex,
    #[error("invalid header name")]
    InvalidHeaderName,
    /// The header is owned by the HTTP stack; holds its canonical name.
    #[error("header {name} cannot be rewritten")]
    HeaderNotRewritable { name: String },
    #[error("value contains a line break or a NUL byte")]
    InvalidHeaderValue,
    #[error("value must be a status from 200 to 599, except 204 and 304")]
    InvalidStatus,
    /// A `respond` value is malformed; holds what is wrong, never the value.
    #[error("value must be JSON {{status, headers, body_b64}}: {0}")]
    InvalidRespond(&'static str),
    #[error("value must be http(s)://host[:port] without path, query or userinfo")]
    InvalidTarget,
    #[error("unknown action type")]
    UnknownType,
}

/// `Result` with [`Error`] as the default error type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

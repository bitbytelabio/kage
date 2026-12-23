//! The rule model, its limits and wire constants, and the save-time validation that compiles a
//! rule into its executable form.

use std::sync::Arc;

use base64::Engine as _;
use http::uri::{Authority, Scheme};
use kage_http::canonical_key;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{ActionError, PatternError};
use crate::matcher::{CompiledHeaderMatcher, StatusRange, body_allowed, compile_pattern};
use crate::{Error, Header, Result, header_values, parse_path_query, trace};

/// Run time: a larger body skips every rule that reads or rewrites it.
pub const MAX_BODY_SIZE: usize = 1 << 20;
/// Save time: a regex.
pub const MAX_PATTERN_SIZE: usize = 1 << 10;
/// Save time: a set value or a replacement template.
pub const MAX_VALUE_SIZE: usize = 1 << 20;
/// Run time: the result of a replace action.
pub const MAX_EXPANSION: usize = 1 << 20;
/// Rule snapshot: a longer action value is summarized by its length and hash.
pub(crate) const SNAPSHOT_VALUE_MAX: usize = 4 << 10;

/// The phase of a rule that rewrites the request. A rule in any phase other than this one,
/// [`PHASE_RESPONSE`] and [`PHASE_WS_MESSAGE`] is invalid.
pub const PHASE_REQUEST: &str = "request";
/// The phase of a rule that rewrites the response.
pub const PHASE_RESPONSE: &str = "response";
/// The phase of a rule or tamper hook run on each WebSocket text message; its matchers see the
/// handshake request as a request-phase rule does.
pub const PHASE_WS_MESSAGE: &str = "ws_message";

/// Request action.
pub const ACTION_SET_METHOD: &str = "set_method";
/// Request action.
pub const ACTION_SET_PATH_QUERY: &str = "set_path_query";
/// Request action; path and query only.
pub const ACTION_REPLACE_URL: &str = "replace_url";
/// Header action.
pub const ACTION_DELETE_HEADER: &str = "delete_header";
/// Header action.
pub const ACTION_SET_HEADER: &str = "set_header";
/// Header action.
pub const ACTION_REPLACE_HEADER: &str = "replace_header";
/// Header action: adds `value` after the header's existing values.
pub const ACTION_ADD_HEADER: &str = "add_header";
/// Request action: `regex` and the template rewrite the request line `METHOD target HTTP/1.1`;
/// the method and the path and query are taken back from the result (the version is ignored).
pub const ACTION_REPLACE_FIRST_LINE: &str = "replace_first_line";
/// Response action: `regex` and the template rewrite the status line `HTTP/1.1 200 OK`; the
/// status is taken back from the result (the reason phrase and the version are ignored).
pub const ACTION_REPLACE_STATUS_LINE: &str = "replace_status_line";
/// Body action.
pub const ACTION_SET_BODY: &str = "set_body";
/// Body action.
pub const ACTION_REPLACE_BODY: &str = "replace_body";
/// Response action.
pub const ACTION_SET_STATUS: &str = "set_status";
/// Request action (map local): answers the request without contacting the target. `value` is
/// JSON `{"status": u16, "headers": [[name, value], …], "body_b64": "…"}`; later rules of the
/// phase do not run.
pub const ACTION_RESPOND: &str = "respond";
/// Request action (map remote): `value` is `scheme://host[:port]` (http or https). The request
/// goes to that origin with its path and query kept, and `Host` set to the new authority.
pub const ACTION_SET_TARGET: &str = "set_target";
/// Save time: the decoded body of a [`ACTION_RESPOND`] action.
pub const MAX_RESPOND_BODY: usize = 10 << 20;
/// Save time: the JSON value of a [`ACTION_RESPOND`] action (a base64 body of
/// [`MAX_RESPOND_BODY`] plus headers).
const MAX_RESPOND_VALUE: usize = MAX_RESPOND_BODY / 3 * 4 + (64 << 10);

/// The response a [`ACTION_RESPOND`] action answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CannedResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// Matches a header by name. An empty `value_regex` tests presence; otherwise one value of the
/// header must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename = "HeaderMatcher")]
pub struct HeaderMatcher {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value_regex: String,
}

/// The conditions a message must meet for a rule to run, combined with AND; an absent matcher
/// is true. In the response phase the request matchers see the request as it was sent to the
/// target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename = "Matchers")]
pub struct Matchers {
    /// Case-insensitive.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Host name without port: exact, or `*.suffix`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// Matched against the request target (path and query).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url_regex: String,
    /// Request headers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderMatcher>,
    /// Request body.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub body_regex: String,
    /// Response: `"404"` or `"4xx"`, any of.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub status: Vec<String>,
    /// Response.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resp_headers: Vec<HeaderMatcher>,
    /// Response.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resp_body_regex: String,
    /// `in` or `out` of the project scope (by the request URL); empty: either. Without an
    /// active scope (no include rule) neither matches.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// WebSocket message rules: `c2s` (to the server) or `s2c` (to the client); empty: both.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub direction: String,
}

/// One step of a rule. `value` is the new value (`set_*`) or the replacement template
/// (`replace_*`, `Captures::expand` syntax: `$1`, `${name}`). `sensitive` keeps the value out of
/// the API, the trace and the rule snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename = "Action")]
pub struct Action {
    /// One of the `ACTION_*` values.
    #[serde(rename = "type")]
    pub typ: String,
    /// Header actions.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// `replace_*` actions.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub regex: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// `replace_*` actions: `regex` is plain text and `value` is inserted as written (no `$`
    /// expansion).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub literal: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
}

/// One rewrite rule. Within a rule the actions run in a fixed order: method and URL,
/// delete_header, set_header and replace_header, body, status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename = "Rule")]
pub struct RewriteRule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    /// [`PHASE_REQUEST`], [`PHASE_RESPONSE`] or [`PHASE_WS_MESSAGE`].
    pub phase: String,
    pub priority: i64,
    pub matchers: Matchers,
    /// Always serialized: `None` encodes as `null`, `Some(vec![])` as `[]`; both fail
    /// [`validate`].
    pub actions: Option<Vec<Action>>,
    pub note: String,
}

/// The first reason a rule cannot be saved. The message never contains an action value.
pub fn validate(r: &RewriteRule) -> Result<()> {
    compile_rule(r).map(|_| ())
}

/// A validated action, ready to run.
#[derive(Debug)]
pub(crate) struct CompiledAction {
    pub(crate) typ: String,
    /// Canonical header name.
    pub(crate) name: String,
    pub(crate) re: Option<Regex>,
    pub(crate) value: String,
    pub(crate) status: i64,
    pub(crate) sensitive: bool,
    /// [`ACTION_RESPOND`]: the parsed response.
    pub(crate) respond: Option<Arc<CannedResponse>>,
    /// [`ACTION_SET_TARGET`]: the new scheme and authority.
    pub(crate) target: Option<(Scheme, Authority)>,
}

/// A validated rule: its compiled matchers and its actions in execution order.
#[derive(Debug, Default)]
pub(crate) struct CompiledRule {
    pub(crate) id: i64,
    pub(crate) phase: String,
    /// Rule snapshot JSON.
    pub(crate) snapshot: String,

    /// Upper case; empty: no method matcher.
    pub(crate) methods: Vec<String>,
    /// Lower case; with `host_glob`, the suffix including its leading dot.
    pub(crate) host: String,
    pub(crate) host_glob: bool,
    pub(crate) url_re: Option<Regex>,
    pub(crate) headers: Vec<CompiledHeaderMatcher>,
    pub(crate) body_re: Option<Regex>,
    pub(crate) status: Vec<StatusRange>,
    pub(crate) resp_headers: Vec<CompiledHeaderMatcher>,
    pub(crate) resp_body_re: Option<Regex>,
    /// `Some(true)`: in scope only; `Some(false)`: out of scope only.
    pub(crate) scope: Option<bool>,
    /// WebSocket rules: `Some(true)`: messages from the client only; `Some(false)`: from the
    /// server only.
    pub(crate) direction: Option<bool>,

    /// In execution order.
    pub(crate) actions: Vec<CompiledAction>,
    /// The rule reads or rewrites the request body.
    pub(crate) req_body: bool,
    /// The rule reads or rewrites the response body.
    pub(crate) resp_body: bool,
}

pub(crate) fn compile_rule(r: &RewriteRule) -> Result<CompiledRule> {
    if r.name.trim().is_empty() {
        return Err(Error::EmptyName);
    }
    if r.phase != PHASE_REQUEST && r.phase != PHASE_RESPONSE && r.phase != PHASE_WS_MESSAGE {
        return Err(Error::InvalidPhase);
    }
    let ws = r.phase == PHASE_WS_MESSAGE;
    let m = &r.matchers;
    if ws
        && (!m.body_regex.is_empty()
            || !m.status.is_empty()
            || !m.resp_headers.is_empty()
            || !m.resp_body_regex.is_empty())
    {
        return Err(Error::WsMatchers);
    }
    let mut c = CompiledRule {
        id: r.id,
        phase: r.phase.clone(),
        ..CompiledRule::default()
    };
    c.scope = match m.scope.as_str() {
        "" => None,
        "in" => Some(true),
        "out" => Some(false),
        _ => return Err(Error::InvalidScope),
    };
    c.direction = match m.direction.as_str() {
        "" => None,
        _ if !ws => return Err(Error::DirectionOutsideWs),
        "c2s" => Some(true),
        "s2c" => Some(false),
        _ => return Err(Error::InvalidDirection),
    };
    c.compile_matchers(m)?;
    let actions = r.actions.as_deref().unwrap_or_default();
    if actions.is_empty() {
        return Err(Error::NoActions);
    }
    let mut body_action = false;
    for (i, a) in actions.iter().enumerate() {
        let ca = compile_action(&r.phase, a).map_err(|source| Error::Action {
            index: i + 1,
            typ: a.typ.clone(),
            source,
        })?;
        body_action = body_action || action_class(&ca.typ) == Class::Body;
        c.actions.push(ca);
    }
    c.actions.sort_by_key(|a| action_class(&a.typ)); // stable: equal classes keep their order
    // A ws_message rule rewrites messages, never an HTTP body.
    if r.phase == PHASE_REQUEST {
        c.req_body = c.body_re.is_some() || body_action;
    } else if r.phase == PHASE_RESPONSE {
        c.req_body = c.body_re.is_some();
        c.resp_body = c.resp_body_re.is_some() || body_action;
    }
    c.snapshot = trace::rule_snapshot(r);
    Ok(c)
}

/// Execution classes, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Class {
    /// Method and URL.
    Target,
    DeleteHeader,
    Header,
    Body,
    Status,
    /// Answers the request; runs after every other action of its rule.
    Respond,
}

pub(crate) fn action_class(typ: &str) -> Class {
    match typ {
        ACTION_SET_METHOD
        | ACTION_SET_PATH_QUERY
        | ACTION_REPLACE_URL
        | ACTION_SET_TARGET
        | ACTION_REPLACE_FIRST_LINE => Class::Target,
        ACTION_RESPOND => Class::Respond,
        ACTION_DELETE_HEADER => Class::DeleteHeader,
        ACTION_SET_HEADER | ACTION_REPLACE_HEADER | ACTION_ADD_HEADER => Class::Header,
        ACTION_SET_BODY | ACTION_REPLACE_BODY => Class::Body,
        ACTION_SET_STATUS | ACTION_REPLACE_STATUS_LINE => Class::Status,
        _ => Class::Status,
    }
}

fn compile_action(phase: &str, a: &Action) -> Result<CompiledAction, ActionError> {
    let mut ca = CompiledAction {
        typ: a.typ.clone(),
        name: String::new(),
        re: None,
        value: a.value.clone(),
        status: 0,
        sensitive: a.sensitive,
        respond: None,
        target: None,
    };
    let max = if a.typ == ACTION_RESPOND {
        MAX_RESPOND_VALUE
    } else {
        MAX_VALUE_SIZE
    };
    if a.value.len() > max {
        return Err(ActionError::ValueTooLong);
    }
    match a.typ.as_str() {
        ACTION_SET_BODY | ACTION_REPLACE_BODY => {}
        _ if phase == PHASE_WS_MESSAGE => return Err(ActionError::NotInWsPhase),
        ACTION_SET_METHOD
        | ACTION_SET_PATH_QUERY
        | ACTION_REPLACE_URL
        | ACTION_RESPOND
        | ACTION_SET_TARGET
        | ACTION_REPLACE_FIRST_LINE
            if phase != PHASE_REQUEST =>
        {
            return Err(ActionError::RequestPhaseOnly);
        }
        ACTION_SET_STATUS | ACTION_REPLACE_STATUS_LINE if phase != PHASE_RESPONSE => {
            return Err(ActionError::ResponsePhaseOnly);
        }
        _ => {}
    }
    match a.typ.as_str() {
        ACTION_SET_METHOD => {
            if !is_valid_token(&a.value) || a.value.eq_ignore_ascii_case("CONNECT") {
                return Err(ActionError::InvalidMethod);
            }
        }
        ACTION_SET_PATH_QUERY => {
            if parse_path_query(&a.value).is_none() {
                return Err(ActionError::InvalidPathQuery);
            }
        }
        ACTION_REPLACE_URL
        | ACTION_REPLACE_BODY
        | ACTION_REPLACE_FIRST_LINE
        | ACTION_REPLACE_STATUS_LINE => ca.re = Some(required_pattern(&a.regex, a.literal)?),
        ACTION_DELETE_HEADER => ca.name = header_target(&a.name)?,
        ACTION_SET_HEADER | ACTION_ADD_HEADER => {
            ca.name = header_target(&a.name)?;
            header_value(a.value.as_bytes())?;
        }
        ACTION_REPLACE_HEADER => {
            ca.name = header_target(&a.name)?;
            ca.re = Some(required_pattern(&a.regex, a.literal)?);
            header_value(a.value.as_bytes())?;
        }
        ACTION_SET_BODY => {}
        ACTION_SET_STATUS => match a.value.parse::<i64>() {
            Ok(n) if (200..=599).contains(&n) && body_allowed(n) => ca.status = n,
            _ => return Err(ActionError::InvalidStatus),
        },
        ACTION_RESPOND => ca.respond = Some(Arc::new(canned_response(&a.value)?)),
        ACTION_SET_TARGET => ca.target = Some(target_origin(&a.value)?),
        _ => return Err(ActionError::UnknownType),
    }
    // A literal replacement is inserted as written: `$` is escaped for the template.
    if a.literal && ca.re.is_some() {
        ca.value = a.value.replace('$', "$$");
    }
    Ok(ca)
}

impl CompiledAction {
    /// The value a sensitive action is configured with, as it writes it; `None` of one that is no
    /// text to look for: a method, a status, an answer, or a replacement that takes groups.
    pub(crate) fn secret(&self) -> Option<String> {
        if !self.sensitive
            || matches!(
                self.typ.as_str(),
                ACTION_SET_METHOD | ACTION_SET_STATUS | ACTION_RESPOND
            )
        {
            return None;
        }
        if self.re.is_none() {
            return Some(self.value.clone());
        }
        let mut parts = self.value.split("$$");
        let plain = !parts.any(|p| p.contains('$'));
        plain.then(|| self.value.replace("$$", "$"))
    }
}

/// Parses the JSON value of a [`ACTION_RESPOND`] action.
fn canned_response(value: &str) -> Result<CannedResponse, ActionError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        status: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body_b64: String,
    }
    let w: Wire =
        serde_json::from_str(value).map_err(|_| ActionError::InvalidRespond("not valid JSON"))?;
    if !(100..=599).contains(&w.status) {
        return Err(ActionError::InvalidRespond("status must be 100 to 599"));
    }
    for (name, v) in &w.headers {
        if !is_valid_token(name) {
            return Err(ActionError::InvalidHeaderName);
        }
        header_value(v.as_bytes())?;
    }
    let body = base64::engine::general_purpose::STANDARD
        .decode(w.body_b64.as_bytes())
        .map_err(|_| ActionError::InvalidRespond("body_b64 is not base64"))?;
    if body.len() > MAX_RESPOND_BODY {
        return Err(ActionError::InvalidRespond("body over 10 MiB"));
    }
    Ok(CannedResponse {
        status: w.status,
        headers: w.headers,
        body,
    })
}

/// Parses the `scheme://host[:port]` value of a [`ACTION_SET_TARGET`] action.
fn target_origin(value: &str) -> Result<(Scheme, Authority), ActionError> {
    let uri: http::Uri = value.parse().map_err(|_| ActionError::InvalidTarget)?;
    let parts = uri.into_parts();
    let (Some(scheme), Some(authority)) = (parts.scheme, parts.authority) else {
        return Err(ActionError::InvalidTarget);
    };
    let bare_path = parts
        .path_and_query
        .is_none_or(|pq| pq.as_str().is_empty() || pq.as_str() == "/");
    let http = scheme == Scheme::HTTP || scheme == Scheme::HTTPS;
    if !http || !bare_path || authority.as_str().contains('@') || value.ends_with('/') {
        return Err(ActionError::InvalidTarget);
    }
    Ok((scheme, authority))
}

/// The `regex` of a replace action; `literal` matches `expr` as plain text.
fn required_pattern(expr: &str, literal: bool) -> Result<Regex, ActionError> {
    if !literal {
        return compile_pattern("regex", expr)?.ok_or(ActionError::EmptyRegex);
    }
    // The size limit applies to the text as written; escaping can double it.
    if expr.is_empty() {
        return Err(ActionError::EmptyRegex);
    }
    if expr.len() > MAX_PATTERN_SIZE {
        return Err(PatternError::TooLong {
            field: "regex",
            max: MAX_PATTERN_SIZE,
        }
        .into());
    }
    Regex::new(&regex::escape(expr))
        .map_err(|source| PatternError::InvalidRegex {
            field: "regex",
            source,
        })
        .map_err(Into::into)
}

/// Refuses the headers a rule must not write — the framing ones the HTTP stack owns and the
/// hop-by-hop ones — and returns the canonical name. `Host` is writable: it changes the header
/// sent, never the server dialed.
pub fn header_target(name: &str) -> Result<String, ActionError> {
    if !is_valid_token(name) {
        return Err(ActionError::InvalidHeaderName);
    }
    let c = canonical_key(name);
    if matches!(
        c.as_str(),
        "Content-Length"
            | "Transfer-Encoding"
            | "Connection"
            | "Keep-Alive"
            | "Te"
            | "Trailer"
            | "Expect"
            | "Upgrade"
    ) || c.starts_with("Proxy-")
    {
        return Err(ActionError::HeaderNotRewritable { name: c });
    }
    Ok(c)
}

/// Rejects CR, LF and NUL bytes in a header value.
pub fn header_value(v: &[u8]) -> Result<(), ActionError> {
    if v.iter().any(|&c| matches!(c, b'\r' | b'\n' | 0)) {
        return Err(ActionError::InvalidHeaderValue);
    }
    Ok(())
}

/// Whether `s` is an RFC 9110 token (a header name, a method).
pub fn is_valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Whether `canonical_name` is listed in the Connection header.
pub fn has_connection_header(h: &Header, canonical_name: &str) -> bool {
    header_values(h, "Connection").iter().any(|v| {
        v.split(|&c| c == b',')
            .map(trim_ows)
            .filter(|part| !part.is_empty())
            .any(|part| str::from_utf8(part).is_ok_and(|p| canonical_key(p) == canonical_name))
    })
}

/// Strips optional whitespace (spaces and tabs) from both ends.
fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

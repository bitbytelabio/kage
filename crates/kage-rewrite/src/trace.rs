//! The rewrite trace: the line model, its wire constants, the hashes ([`sha256_hex`],
//! [`fingerprint`]), and the rule snapshot.

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::rule::{Matchers, RewriteRule, SNAPSHOT_VALUE_MAX};

/// Outcome of an applied line.
pub const OUTCOME_APPLIED: &str = "applied";
/// Outcome of a skipped line.
pub const OUTCOME_SKIPPED: &str = "skipped";
/// Outcome of an error line.
pub const OUTCOME_ERROR: &str = "error";

/// Skip reason.
pub const REASON_STREAM: &str = "not rewritten: stream";
/// Skip reason.
pub const REASON_BINARY: &str = "not rewritten: binary";
/// Skip reason.
pub const REASON_BODY_TOO_LARGE: &str = "not rewritten: body too large";
/// Skip reason.
pub const REASON_CONTENT_ENCODING: &str = "not rewritten: content-encoding";
/// Skip reason.
pub const REASON_NO_BODY_ALLOWED: &str = "not rewritten: no body allowed";
/// Skip reason.
pub const REASON_CONNECTION_HEADER: &str = "header named in Connection";

/// A rewritten path and query is not a valid request URI, or a rewritten request line is not
/// `METHOD /target VERSION`.
pub const ERR_CLASS_INVALID_URL: &str = "invalid_url";
/// A rewritten status line holds no status from 200 to 599 that allows a body.
pub const ERR_CLASS_INVALID_STATUS: &str = "invalid_status";
/// A replace result exceeds `MAX_EXPANSION`.
pub const ERR_CLASS_EXPANSION: &str = "expansion_limit";
/// A rule panicked, e.g. inside an `IsBinary` callback.
pub const ERR_CLASS_PANIC: &str = "panic";
/// Recorded by the proxy, not the engine: the request a rule rewrote could not be sent or
/// answered.
pub const ERR_CLASS_TRANSPORT: &str = "transport_error";

/// Source kind of a rule line in exchange_rewrites.
pub const SOURCE_KIND_RULE: &str = "rule";
/// Source kind of a hook line in exchange_rewrites.
pub const SOURCE_KIND_HOOK: &str = "hook";
/// Source kind of a line for an edit or a drop made by hand in Intercept.
pub const SOURCE_KIND_INTERCEPT: &str = "intercept";
/// Source kind of a line for a request an embedder's guard refused.
pub const SOURCE_KIND_GUARD: &str = "guard";
/// Action of an Intercept line: the message was edited.
pub const ACTION_EDIT: &str = "edit";
/// Action of an Intercept or guard line: the message was not passed on.
pub const ACTION_DROP: &str = "drop";

/// One row of an exchange's rewrite trace, in order. An exchange is
/// rewritten when it has at least one applied line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceLine {
    /// `"request"` or `"response"`.
    pub phase: String,
    /// `"rule"` (default when empty), `"hook"`, `"intercept"` or `"guard"`.
    pub source_kind: String,
    /// 0 on a global or hook line.
    pub rule_id: i64,
    /// 0 on a rule or global line.
    pub hook_id: i64,
    /// 0 on a rule or global line.
    pub hook_version: i64,
    /// The rule or hook metadata as JSON, on its first line in the exchange only.
    pub rule_snapshot: String,
    /// Action type; empty on a skipped line or a panic.
    pub action: String,
    /// `"method"`, `"url"`, `"header:<Name>"`, `"body"` or `"status"`.
    pub field: String,
    /// One of the `OUTCOME_*` values.
    pub outcome: String,
    /// Skip reason or error class.
    pub reason: String,
    /// SHA-256 in hex; once a sensitive action wrote the field, the keyed fingerprint instead,
    /// or empty without a key.
    pub before_hash: String,
    /// As `before_hash`, for the new value.
    pub after_hash: String,
    /// The new value. Empty for a sensitive action, for a field a sensitive action wrote earlier
    /// in the phase, and for every body line but the last one of the phase.
    pub after: Vec<u8>,
}

/// The name in a [`TraceLine::rule_snapshot`]; empty when it holds none.
pub fn snapshot_name(snapshot: &str) -> String {
    #[derive(serde::Deserialize)]
    struct Named {
        #[serde(default)]
        name: String,
    }
    serde_json::from_str::<Named>(snapshot)
        .map(|s| s.name)
        .unwrap_or_default()
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// HMAC-SHA256 truncated to 128 bits, in hex; empty without a key. It is not
/// comparable between instances, and there is no unkeyed fallback.
pub fn fingerprint(key: &[u8], b: &[u8]) -> String {
    if key.is_empty() {
        return String::new();
    }
    // INFALLIBLE: HMAC accepts keys of any length.
    let Ok(mut m) = Hmac::<Sha256>::new_from_slice(key) else {
        return String::new();
    };
    m.update(b);
    hex(&m.finalize().into_bytes()[..16])
}

fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &c in b {
        s.push(char::from(DIGITS[usize::from(c >> 4)]));
        s.push(char::from(DIGITS[usize::from(c & 15)]));
    }
    s
}

/// An action as the rule snapshot shows it.
#[derive(Serialize)]
struct SnapshotAction<'rule> {
    #[serde(rename = "type")]
    typ: &'rule str,
    #[serde(skip_serializing_if = "str::is_empty")]
    name: &'rule str,
    #[serde(skip_serializing_if = "str::is_empty")]
    regex: &'rule str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'rule str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    literal: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    sensitive: bool,
    #[serde(skip_serializing_if = "is_zero")]
    value_len: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    value_sha256: String,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct Snapshot<'rule> {
    id: i64,
    name: &'rule str,
    phase: &'rule str,
    priority: i64,
    matchers: &'rule Matchers,
    actions: Vec<SnapshotAction<'rule>>,
}

/// The rule as JSON with sensitive values left out and values over 4 KiB
/// summarized by their length and hash.
pub(crate) fn rule_snapshot(r: &RewriteRule) -> String {
    let actions = r
        .actions
        .iter()
        .flatten()
        .map(|a| {
            let mut sa = SnapshotAction {
                typ: &a.typ,
                name: &a.name,
                regex: &a.regex,
                value: None,
                literal: a.literal,
                sensitive: a.sensitive,
                value_len: 0,
                value_sha256: String::new(),
            };
            if a.sensitive {
            } else if a.value.len() > SNAPSHOT_VALUE_MAX {
                sa.value_len = a.value.len();
                sa.value_sha256 = sha256_hex(a.value.as_bytes());
            } else {
                sa.value = Some(&a.value);
            }
            sa
        })
        .collect();
    let snap = Snapshot {
        id: r.id,
        name: &r.name,
        phase: &r.phase,
        priority: r.priority,
        matchers: &r.matchers,
        actions,
    };
    // The snapshot is informational: a serialization failure leaves it empty.
    String::from_utf8(serde_json::to_vec(&snap).unwrap_or_default()).unwrap_or_default()
}

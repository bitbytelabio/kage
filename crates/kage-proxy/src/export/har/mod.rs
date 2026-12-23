//! HAR 1.2 document types and limits for traffic import and export.

mod export;
mod import;

pub(crate) use export::{find_header_value, parse_stored_response_head};
pub(crate) use import::{ParsedHarExchange, har_exchange_id, sanitize_har_proto, without_userinfo};

use serde::{Deserialize, Deserializer, Serialize};

pub const HAR_VERSION: &str = "1.2";
pub const DEFAULT_HAR_MAX_IMPORT_ENTRIES: usize = 2000;
pub const DEFAULT_HAR_MAX_IMPORT_BYTES: i64 = 32 << 20;
pub const DEFAULT_HAR_MAX_EXPORT_ENTRIES: usize = 1000;
pub const DEFAULT_HAR_MAX_EXPORT_BYTES: i64 = 20 << 20;
pub const DEFAULT_HAR_MAX_EXPORT_JSON_BYTES: i64 = 31 << 20;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Har {
    pub log: Option<HarLog>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarLog {
    #[serde(default, deserialize_with = "null_as_default")]
    pub version: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub creator: HarCreator,
    #[serde(default)]
    pub entries: Option<Vec<HarEntry>>,
    #[serde(
        rename = "_truncated",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "is_false"
    )]
    pub truncated: bool,
    #[serde(
        rename = "_truncatedReason",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub truncated_reason: String,
    #[serde(
        rename = "_totalMatched",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "is_zero_i32"
    )]
    pub total_matched: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarCreator {
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarCache {}

/// HAR 1.2 `timings` (ms): `blocked`, `dns`, `connect` and `ssl` are -1 when not applicable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarTimings {
    #[serde(default = "har_na", deserialize_with = "null_as_na")]
    pub blocked: f64,
    #[serde(default = "har_na", deserialize_with = "null_as_na")]
    pub dns: f64,
    #[serde(default = "har_na", deserialize_with = "null_as_na")]
    pub connect: f64,
    #[serde(default = "har_na", deserialize_with = "null_as_na")]
    pub ssl: f64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub send: f64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub wait: f64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub receive: f64,
}

impl Default for HarTimings {
    fn default() -> Self {
        Self {
            blocked: -1.0,
            dns: -1.0,
            connect: -1.0,
            ssl: -1.0,
            send: 0.0,
            wait: 0.0,
            receive: 0.0,
        }
    }
}

fn har_na() -> f64 {
    -1.0
}

fn null_as_na<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    Ok(Option::<f64>::deserialize(d)?.unwrap_or(-1.0))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarEntry {
    #[serde(
        rename = "startedDateTime",
        default,
        deserialize_with = "null_as_default"
    )]
    pub started_date_time: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub time: f64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub request: HarRequest,
    #[serde(default, deserialize_with = "null_as_default")]
    pub response: HarResponse,
    #[serde(default, deserialize_with = "null_as_default")]
    pub cache: HarCache,
    #[serde(default, deserialize_with = "null_as_default")]
    pub timings: HarTimings,
    #[serde(
        rename = "_satoExchangeId",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub sato_exchange_id: String,
    /// Sides edited in the proxy (`req`, `resp`, `req,resp`): the entry holds the request the
    /// server got and the response it gave.
    #[serde(
        rename = "_edited",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub edited: String,
    /// Sides not passed on: the server never got the request, or the client the response.
    #[serde(
        rename = "_dropped",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub dropped: String,
    /// Sides with [`MASK`](crate::MASK) in place of what a sensitive rule wrote.
    #[serde(
        rename = "_masked",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub masked: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarRequest {
    #[serde(default, deserialize_with = "null_as_default")]
    pub method: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub url: String,
    #[serde(rename = "httpVersion", default, deserialize_with = "null_as_default")]
    pub http_version: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub cookies: Vec<HarCookie>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub headers: Vec<HarHeader>,
    #[serde(rename = "queryString", default, deserialize_with = "null_as_default")]
    pub query_string: Vec<HarParam>,
    #[serde(rename = "postData", default, skip_serializing_if = "Option::is_none")]
    pub post_data: Option<HarPostData>,
    #[serde(rename = "headersSize", default, deserialize_with = "null_as_default")]
    pub headers_size: i32,
    #[serde(rename = "bodySize", default, deserialize_with = "null_as_default")]
    pub body_size: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarPostData {
    #[serde(
        rename = "mimeType",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub mime_type: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub params: Vec<HarParam>,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub text: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub encoding: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarParam {
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub value: String,
    #[serde(
        rename = "fileName",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub file_name: String,
    #[serde(
        rename = "contentType",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub content_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarCookie {
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub value: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub path: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub domain: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub expires: String,
    #[serde(
        rename = "httpOnly",
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "is_false"
    )]
    pub http_only: bool,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "is_false"
    )]
    pub secure: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub status: i32,
    #[serde(rename = "statusText", default, deserialize_with = "null_as_default")]
    pub status_text: String,
    #[serde(rename = "httpVersion", default, deserialize_with = "null_as_default")]
    pub http_version: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub cookies: Vec<HarCookie>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub headers: Vec<HarHeader>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub content: HarContent,
    #[serde(rename = "redirectURL", default, deserialize_with = "null_as_default")]
    pub redirect_url: String,
    #[serde(rename = "headersSize", default, deserialize_with = "null_as_default")]
    pub headers_size: i32,
    #[serde(rename = "bodySize", default, deserialize_with = "null_as_default")]
    pub body_size: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarContent {
    #[serde(default, deserialize_with = "null_as_default")]
    pub size: i32,
    #[serde(rename = "mimeType", default, deserialize_with = "null_as_default")]
    pub mime_type: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub text: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub encoding: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarHeader {
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct HarImportOptions {
    pub max_entries: usize,
    pub max_total_bytes: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarImportError {
    pub index: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HarImportResult {
    pub imported: i32,
    pub skipped: i32,
    pub failed: i32,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<HarImportError>,
}

#[derive(Debug, Clone, Default)]
pub struct HarExportOptions {
    /// `log.creator.name`; empty means `kage`.
    pub creator_name: String,
    pub creator_version: String,
    pub max_entries: usize,
    pub max_total_bytes: i64,
    pub max_json_bytes: i64,
}

#[derive(Debug, Clone, Default)]
pub struct HarExportMeta {
    pub exported: i32,
    pub total_matched: i32,
    pub total_bytes: i64,
    pub truncated: bool,
    pub truncated_reason: String,
}

fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

/// `raw` without the `user[:password]@` of its authority, the rest kept as written.
pub(crate) fn redact_url_userinfo(raw: &str) -> String {
    let s = raw.trim();
    let Some(scheme_end) = s.find("://") else {
        return s.to_owned();
    };
    let rest = &s[scheme_end + 3..];
    let auth_end = rest.find(['/', '?', '#']);
    let (auth, tail) = match auth_end {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if let Some(at) = auth.rfind('@') {
        return format!("{}{}{}", &s[..scheme_end + 3], &auth[at + 1..], tail);
    }
    s.to_owned()
}

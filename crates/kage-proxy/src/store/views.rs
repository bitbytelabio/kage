//! Exchange metadata rows, page queries, request/response views and text formatting helpers.

use std::collections::BTreeMap;

use http::Uri;
use kage_engine::{FlowRequest, FlowResponse, Headers, uri_host_port};
use serde::{Deserialize, Serialize};

use crate::store::sqlite_pool::row_string;

pub(super) const UNAVAILABLE_MARKER: &str = "[original request unavailable]\n";

const BINARY_TYPES: &[&str] = &[
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/octet-stream",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/x-rar",
    "application/pdf",
    "application/x-msdownload",
    "application/vnd.android.package-archive",
    "application/java-archive",
    "application/wasm",
    "application/x-shockwave-flash",
];

/// One row of the traffic index returned by `search`, `page`, and `meta`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeMeta {
    pub id: String,
    pub ts: i64,
    pub host: String,
    pub method: String,
    pub url_template: String,
    pub url: String,
    pub status: i32,
    pub content_type: String,
    pub resp_len: i64,
    pub path: String,
    pub rewritten: bool,
    /// Where the exchange came from (`kage_proxy::origin`).
    #[serde(default)]
    pub origin: String,
    /// Source tag of the client that sent it (`Proxy-Authorization` password); empty if none.
    #[serde(default)]
    pub tag: String,
    /// The exchange this one was derived from (replay lineage); empty if none.
    #[serde(default)]
    pub parent_id: String,
    /// HTTP version of the request (`HTTP/1.1`, `HTTP/2.0`); empty when not recorded.
    #[serde(default)]
    pub proto: String,
    /// Upstream server address; empty when not recorded.
    #[serde(default)]
    pub ip: String,
}

/// Fired after an exchange row is committed (see `Traffic::subscribe`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExchangeEvent {
    pub id: String,
    pub ts: i64,
    pub tag: String,
    pub origin: String,
    pub parent_id: String,
    pub proto: String,
    pub ip: String,
    pub host: String,
    pub method: String,
    pub url: String,
    pub url_template: String,
    pub status: i32,
    pub content_type: String,
    /// Response body bytes.
    pub resp_len: i64,
    /// A rewrite rule or hook changed the exchange.
    pub rewritten: bool,
    /// The highlight set while Intercept held it; empty if none.
    pub hl: String,
    /// The note set while Intercept held it; empty if none.
    pub note: String,
}

/// Distinct recorded host plus its exchange count.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCount {
    pub host: String,
    pub count: i32,
}

/// Host filter of [`Traffic::sitemap`](crate::Traffic::sitemap), as in `page`: `host` is a
/// substring, `hosts` an exact list, and `match_none` matches nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteMapQuery {
    pub hosts: Vec<String>,
    pub host: String,
    pub match_none: bool,
    /// Scope view filter (as [`PageQuery::scope`]); ignored while the scope has no include
    /// rules.
    pub scope: ScopeFilter,
}

/// One node of the site map tree: a host, a directory (path prefix) or an endpoint
/// (a URL template).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SiteMapNode {
    /// `host`, `host/dir/…/` or `host/template`.
    pub key: String,
    /// Key of the parent node; empty for a host.
    pub parent: String,
    pub label: String,
    /// `host`, `dir` or `endpoint`.
    pub kind: &'static str,
    pub host: String,
    /// The URL template (endpoint) or path prefix (dir); empty for a host.
    pub path: String,
    /// Endpoint methods, sorted; empty on other nodes.
    pub methods: Vec<String>,
    /// Endpoint statuses, sorted; empty on other nodes.
    pub statuses: Vec<i32>,
    /// Query parameter names seen on the endpoint (at most 50, sorted).
    pub params: Vec<String>,
    /// Exchanges at or below the node.
    pub count: i64,
    pub last_ts: i64,
}

/// The site map of recorded traffic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SiteMap {
    /// Grouped by host; each host node first, then its directories and endpoints in key
    /// order. An endpoint whose template ends in `/` has `#` appended to its key.
    pub nodes: Vec<SiteMapNode>,
    /// The row cap was reached; the map is partial.
    pub truncated: bool,
    /// Hosts with recorded rows but none in the scope view (sorted, at most
    /// `SITEMAP_HIDDEN_HOSTS`); empty for [`ScopeFilter::All`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hidden_hosts: Vec<String>,
}

/// Optional filters and sort order for `page` and `export_har`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageQuery {
    pub host: String,
    pub hosts: Vec<String>,
    /// Exact exchange ID allow-list (empty = no ID filter).
    pub ids: Vec<String>,
    pub match_none: bool,
    pub method: String,
    pub query: String,
    pub body: String,
    pub path: String,
    pub status: String,
    pub rewritten: String,
    /// Exact `origin` filter; empty matches every origin.
    pub origin: String,
    /// Exact host; empty matches every host.
    pub host_exact: String,
    /// Exact URL template ("/" also matches an empty template); empty matches every template.
    pub template: String,
    /// Literal URL-template prefix (no wildcards); empty matches every template.
    pub template_prefix: String,
    /// Leaves out intruder and authorization-matrix probes, as the site map does.
    pub exclude_probes: bool,
    pub resp_min: i64,
    pub resp_max: i64,
    pub sort: String,
    pub order: String,
    /// Exact source tag; empty matches every tag.
    pub tag: String,
    /// Only exchanges recorded at or after this unix second; `0` matches all.
    pub since: i64,
    /// Only exchanges recorded at or before this unix second; `0` = no bound.
    pub until: i64,
    /// Scope view filter (see [`Traffic::set_scope`](crate::Traffic::set_scope)); ignored
    /// while the scope has no include rules.
    pub scope: ScopeFilter,
}

/// Which side of the scope view a query keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeFilter {
    /// Everything (no filter).
    #[default]
    All,
    /// In-scope exchanges only.
    In,
    /// Out-of-scope exchanges only.
    Out,
}

impl ScopeFilter {
    /// Parses `in`, `out` or `all`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "in" => Some(Self::In),
            "out" => Some(Self::Out),
            "all" | "" => Some(Self::All),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

impl Default for PageQuery {
    fn default() -> Self {
        Self {
            host: String::new(),
            hosts: Vec::new(),
            ids: Vec::new(),
            match_none: false,
            method: String::new(),
            query: String::new(),
            body: String::new(),
            path: String::new(),
            status: String::new(),
            rewritten: String::new(),
            origin: String::new(),
            host_exact: String::new(),
            template: String::new(),
            template_prefix: String::new(),
            exclude_probes: false,
            resp_min: -1,
            resp_max: -1,
            sort: String::new(),
            order: String::new(),
            tag: String::new(),
            since: 0,
            until: 0,
            scope: ScopeFilter::All,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RequestView {
    pub method: String,
    /// The request target as the proxy received it.
    pub url: Option<Uri>,
    pub proto: String,
    pub header: Headers,
    pub raw_host: String,
    pub body: Vec<u8>,
    pub unavailable: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ResponseView {
    pub status: i32,
    pub header: Headers,
    pub body: Vec<u8>,
}

pub(crate) fn flow_request_view(r: &FlowRequest) -> RequestView {
    RequestView {
        method: r.method.clone(),
        url: Some(r.url.clone()),
        proto: r.proto.clone(),
        header: r.header.clone(),
        raw_host: r.raw.host.clone(),
        body: r.body.clone(),
        unavailable: false,
    }
}

pub(crate) fn flow_response_view(r: &FlowResponse) -> ResponseView {
    ResponseView {
        status: i32::from(r.status_code),
        header: r.header.clone(),
        body: r.body.clone().unwrap_or_default(),
    }
}

pub(super) fn scan_exchange_meta(
    r: &rusqlite::Row<'_>,
    with_rewritten: bool,
) -> rusqlite::Result<ExchangeMeta> {
    let rewritten = if with_rewritten {
        r.get::<_, i32>(15)? != 0
    } else {
        false
    };
    Ok(ExchangeMeta {
        id: row_string(r, 0)?,
        ts: r.get(1)?,
        host: row_string(r, 2)?,
        method: row_string(r, 3)?,
        url_template: row_string(r, 4)?,
        url: row_string(r, 5)?,
        status: r.get(6)?,
        content_type: row_string(r, 7)?,
        resp_len: r.get::<_, i64>(8)?,
        path: row_string(r, 9)?,
        rewritten,
        origin: row_string(r, 10)?,
        tag: row_string(r, 11)?,
        parent_id: row_string(r, 12)?,
        proto: row_string(r, 13)?,
        ip: row_string(r, 14)?,
    })
}

pub fn is_binary_body(content_type: &str, body: &[u8]) -> bool {
    let mut ct = content_type.trim().to_lowercase();
    if let Some(i) = ct.find(';') {
        ct = ct[..i].trim().to_owned();
    }
    for p in BINARY_TYPES {
        if ct.starts_with(p) {
            return true;
        }
    }
    clip_bytes(body, 512).contains(&0)
}

pub(crate) fn binary_tag(content_type: &str, body: &[u8]) -> String {
    binary_tag_sized(content_type, body, body.len() as u64)
}

/// [`binary_tag`] of a `len`-byte body of which only `head` is at hand.
pub(crate) fn binary_tag_sized(content_type: &str, head: &[u8], len: u64) -> String {
    let mut ct = content_type.trim();
    if ct.is_empty() {
        ct = "application/octet-stream";
    }
    let magic = hex::encode(clip_bytes(head, 4));
    format!("[binary {ct}, {len} bytes, magic={magic}]")
}

pub fn clip_bytes(b: &[u8], n: usize) -> &[u8] {
    if b.len() <= n { b } else { &b[..n] }
}

/// Cuts `b` to at most `n` bytes without splitting a multi-byte UTF-8 rune.
pub fn truncate_utf8(b: &[u8], n: usize) -> String {
    if b.len() <= n {
        return String::from_utf8_lossy(b).into_owned();
    }
    // Drops at most 3 trailing bytes that end in no valid character: the cut-off head of one.
    let mut slice = &b[..n];
    let mut budget = 3;
    while budget > 0 {
        let tail = &slice[slice.len().saturating_sub(4)..];
        let bad = tail
            .utf8_chunks()
            .last()
            .map_or(0, |chunk| chunk.invalid().len());
        if bad == 0 {
            break;
        }
        let cut = bad.min(budget);
        slice = &slice[..slice.len() - cut];
        budget -= cut;
    }
    String::from_utf8_lossy(slice).into_owned()
}

pub(crate) fn opt_nonempty(s: &str) -> Option<&str> {
    if s.is_empty() { None } else { Some(s) }
}

pub(crate) fn header_lines(h: &Headers) -> String {
    let mut out = String::new();
    for (k, vs) in h.iter() {
        for v in vs {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(&String::from_utf8_lossy(v));
            out.push('\n');
        }
    }
    out
}

pub(crate) fn header_lines_map(h: &BTreeMap<String, Vec<String>>) -> String {
    let mut out = String::new();
    for (k, vs) in h {
        for v in vs {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push('\n');
        }
    }
    out
}

pub(crate) fn request_head(rq: &RequestView, target: &str) -> String {
    let url_host = rq.url.as_ref().map_or("", uri_host_port);
    if rq.unavailable {
        format!(
            "{} {} {}\n{}{}",
            rq.method,
            target,
            rq.proto,
            request_header_lines_of(&Headers::new(), url_host, &rq.raw_host),
            UNAVAILABLE_MARKER
        )
    } else {
        format!(
            "{} {} {}\n{}",
            rq.method,
            target,
            rq.proto,
            request_header_lines_of(&rq.header, url_host, &rq.raw_host)
        )
    }
}

pub(super) fn request_header_lines_of(header: &Headers, url_host: &str, raw_host: &str) -> String {
    let header_host = header.get("Host");
    let mut headers = header.clone();
    headers.del("Host");
    let host = if !header_host.trim().is_empty() {
        header_host.as_str()
    } else if !raw_host.trim().is_empty() {
        raw_host
    } else {
        url_host
    };
    let host = host.trim();
    let mut out = String::new();
    if !host.is_empty() {
        out.push_str("Host: ");
        out.push_str(host);
        out.push('\n');
    }
    out.push_str(&header_lines(&headers));
    out
}

pub(super) fn assemble_raw(head: &str, body: &[u8], blob: Option<&str>, total: i64) -> String {
    let mut out = String::with_capacity(head.len() + body.len() + 64);
    out.push_str(head);
    out.push('\n');
    out.push_str(&String::from_utf8_lossy(body));
    if let Some(h) = blob
        && !h.is_empty()
    {
        out.push_str(&format!("\n…[truncated] @blob sha256:{h} (len={total})"));
    }
    out
}

pub(crate) fn valid_header_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header_lines_of_prefers_header_host_over_raw_host() {
        let mut h = Headers::new();
        h.set("Host", "edited.test");
        h.set("X-Test", "1");
        let lines = request_header_lines_of(&h, "url.test", "stale.test");
        assert!(lines.starts_with("Host: edited.test\n"), "{lines}");
        assert!(!lines.contains("stale.test"), "{lines}");

        // Without a Host header (e.g. HTTP/2 :authority), raw_host is still used.
        let mut h2 = Headers::new();
        h2.set("X-Test", "1");
        let lines_h2 = request_header_lines_of(&h2, "url.test", "auth.test");
        assert!(lines_h2.starts_with("Host: auth.test\n"), "{lines_h2}");
    }
}

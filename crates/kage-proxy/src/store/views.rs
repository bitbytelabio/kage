//! Exchange metadata rows, page queries, request/response views and text formatting helpers.

use http::Uri;
use http::uri::Authority;
use kage_engine::{Flow, FlowRequest, client_response_headers, proto_string, uri_host_port};
use kage_query::Sides;
use serde::{Deserialize, Serialize};

use crate::store::sqlite_pool::row_string;
use crate::store::versions::Marks;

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
    /// Edited on either side.
    pub rewritten: bool,
    /// The sides Intercept, a rewrite rule or a hook changed. The row shows the request the
    /// server got and the response it gave; [`Traffic::exchange_parts_at`](crate::Traffic::exchange_parts_at)
    /// reads the other versions.
    #[serde(default)]
    pub edited: Sides,
    /// The sides not passed on: the server never got the request, or the client never got the
    /// response.
    #[serde(default)]
    pub dropped: Sides,
    /// Edited sides of which only the original is recorded: the row shows the request as the
    /// client sent it, not as the server got it.
    #[serde(default)]
    pub original_only: Sides,
    /// Sides a sensitive rule wrote to: [`MASK`](crate::MASK) stands for what it wrote.
    #[serde(default)]
    pub masked: Sides,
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
    /// Edited on either side.
    pub rewritten: bool,
    /// As [`ExchangeMeta::edited`].
    pub edited: Sides,
    /// As [`ExchangeMeta::dropped`].
    pub dropped: Sides,
    /// The highlight set while Intercept held it; empty if none.
    pub hl: String,
    /// The note set while Intercept held it; empty if none.
    pub note: String,
}

impl From<ExchangeMeta> for ExchangeEvent {
    fn from(m: ExchangeMeta) -> Self {
        Self {
            id: m.id,
            ts: m.ts,
            tag: m.tag,
            origin: m.origin,
            parent_id: m.parent_id,
            proto: m.proto,
            ip: m.ip,
            host: m.host,
            method: m.method,
            url: m.url,
            url_template: m.url_template,
            status: m.status,
            content_type: m.content_type,
            resp_len: m.resp_len,
            rewritten: m.rewritten,
            edited: m.edited,
            dropped: m.dropped,
            hl: String::new(),
            note: String::new(),
        }
    }
}

/// Distinct recorded host plus its exchange count.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCount {
    pub host: String,
    pub count: i32,
}

/// Exchanges by who sent them or where they went: those whose source tag starts with one of
/// `tag_prefixes`, and those to one of `hosts` but for the ones whose tag starts with one of
/// `not_tag_prefixes`. With all lists empty it selects nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TagsOrHosts {
    /// Literal prefixes, no wildcards.
    pub tag_prefixes: Vec<String>,
    /// Exact names, ignoring ASCII case.
    pub hosts: Vec<String>,
    /// Literal prefixes, no wildcards.
    pub not_tag_prefixes: Vec<String>,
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
    /// Literal source tag prefix (as [`PageQuery::tag_prefix`]); empty matches every tag.
    pub tag_prefix: String,
    /// Only exchanges without a source tag.
    pub untagged: bool,
    /// As [`PageQuery::any_of`].
    pub any_of: Option<TagsOrHosts>,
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
    /// The source tag of the endpoint's newest exchange; empty on other nodes.
    #[serde(skip)]
    pub last_tag: String,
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
    /// Host names contain one of these, ignoring ASCII case; empty matches every host.
    pub host_any: Vec<String>,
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
    /// Literal source tag prefix (no wildcards); empty matches every tag.
    pub tag_prefix: String,
    /// Only exchanges without a source tag.
    pub untagged: bool,
    /// Only exchanges of these senders or to these hosts; `None` matches all.
    pub any_of: Option<TagsOrHosts>,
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
            host_any: Vec::new(),
            template: String::new(),
            template_prefix: String::new(),
            exclude_probes: false,
            resp_min: -1,
            resp_max: -1,
            sort: String::new(),
            order: String::new(),
            tag: String::new(),
            tag_prefix: String::new(),
            untagged: false,
            any_of: None,
            since: 0,
            until: 0,
            scope: ScopeFilter::All,
        }
    }
}

/// One version of a request as recorded.
#[derive(Debug, Clone, Default)]
pub(crate) struct RequestView {
    pub method: String,
    /// Where it goes, in absolute form.
    pub url: Option<Uri>,
    pub proto: String,
    /// The stored head: the request line, then one `Name: value` line per field.
    pub head: String,
    pub body: Vec<u8>,
}

impl RequestView {
    /// The request of `flow` as it went to the server; until it is sent, as it stands.
    pub(crate) fn sent(flow: &Flow) -> Self {
        let r = &flow.request;
        let mut v = match &flow.upstream {
            Some(up) => Self::on_the_wire(
                &r.method,
                r.url.clone(),
                proto_string(up.version),
                up.authority.as_ref().map(Authority::as_str),
                &up.headers,
            ),
            None => Self::as_it_stands(r),
        };
        // HTTP/1.1 frames a body by the length typed for it.
        let typed = flow.upstream.as_ref().filter(|up| {
            r.keep_length && !matches!(up.version, http::Version::HTTP_2 | http::Version::HTTP_3)
        });
        let typed = typed.and_then(|up| up.headers.get(http::header::CONTENT_LENGTH));
        v.body = cut_to_length(&r.body, typed.and_then(|v| v.to_str().ok())).to_vec();
        v
    }

    /// A request sent as `headers`; `authority` is the `:authority` of HTTP/2 and HTTP/3, shown
    /// as `Host` like the rest of the head.
    pub(crate) fn on_the_wire(
        method: &str,
        url: Uri,
        proto: &str,
        authority: Option<&str>,
        headers: &http::HeaderMap,
    ) -> Self {
        let mut head = request_line(method, &url, proto);
        // First on the wire of every client Kage sends with.
        if headers.contains_key(http::header::HOST) {
            for v in headers.get_all(http::header::HOST) {
                push_field(&mut head, "Host", v.as_bytes());
            }
        } else {
            let host = authority.map_or_else(|| uri_host_port(&url), without_userinfo);
            if !host.is_empty() {
                push_field(&mut head, "Host", host.as_bytes());
            }
        }
        for (k, v) in headers {
            if k != http::header::HOST {
                push_field(&mut head, k.as_str(), v.as_bytes());
            }
        }
        Self {
            method: method.to_owned(),
            url: Some(url),
            proto: proto.to_owned(),
            head,
            body: Vec::new(),
        }
    }

    /// The head of `r` as it stands on the flow, headers in the client's order; no body.
    pub(crate) fn as_it_stands(r: &FlowRequest) -> Self {
        let mut head = request_line(&r.method, &r.url, &r.proto);
        if r.header.get("Host").trim().is_empty() {
            let host = match r.raw.host.trim() {
                "" => uri_host_port(&r.url),
                raw => raw,
            };
            if !host.is_empty() {
                push_field(&mut head, "Host", host.as_bytes());
            }
        }
        let added = r
            .header
            .iter()
            .map(|(k, _)| k)
            .filter(|k| !r.header_order.iter().any(|o| o == k));
        for k in r.header_order.iter().map(String::as_str).chain(added) {
            for v in r.header.values(k) {
                if k != "Host" || !v.trim_ascii().is_empty() {
                    push_field(&mut head, k, v);
                }
            }
        }
        Self {
            method: r.method.clone(),
            url: Some(r.url.clone()),
            proto: r.proto.clone(),
            head,
            body: Vec::new(),
        }
    }
}

/// One version of a response as recorded.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResponseView {
    pub status: i32,
    /// The stored head: `HTTP <status>`, then one `Name: value` line per field.
    pub head: String,
    pub body: Vec<u8>,
}

impl ResponseView {
    /// The head of the response the server of `flow` sent, before Intercept, rules and hooks;
    /// no body. Empty without one.
    pub(crate) fn received(flow: &Flow) -> Self {
        if let Some(r) = &flow.received {
            return Self::of(r.status, &r.headers);
        }
        let Some(r) = &flow.response else {
            return Self::default();
        };
        let mut head = status_line(r.status_code);
        for (k, vs) in r.header.iter() {
            for v in vs {
                push_field(&mut head, k, v);
            }
        }
        Self {
            status: i32::from(r.status_code),
            head,
            body: Vec::new(),
        }
    }

    /// The head of the response the client of `flow` gets as things stand; no body. Its fields
    /// are listed in the order the server sent them, so the two versions compare line by line.
    pub(crate) fn delivered(flow: &Flow) -> Self {
        let (Some(r), Some(h)) = (&flow.response, client_response_headers(flow)) else {
            return Self::default();
        };
        let mut head = status_line(r.status_code);
        let server = flow.received.as_ref().map(|r| &r.headers);
        let server_names = server.into_iter().flat_map(|s| s.keys());
        let new_names = h
            .keys()
            .filter(|k| !server.is_some_and(|s| s.contains_key(*k)));
        for k in server_names.chain(new_names) {
            for v in h.get_all(k) {
                push_field(&mut head, k.as_str(), v.as_bytes());
            }
        }
        Self {
            status: i32::from(r.status_code),
            head,
            body: Vec::new(),
        }
    }

    pub(crate) fn of(status: u16, headers: &http::HeaderMap) -> Self {
        let mut head = status_line(status);
        push_fields(&mut head, headers);
        Self {
            status: i32::from(status),
            head,
            body: Vec::new(),
        }
    }
}

/// The bytes of `body` sent under a typed `Content-Length`: no more than it says.
pub(crate) fn cut_to_length<'b>(body: &'b [u8], typed: Option<&str>) -> &'b [u8] {
    let typed = typed.and_then(|l| l.trim().parse().ok());
    clip_bytes(body, typed.unwrap_or(usize::MAX))
}

fn request_line(method: &str, url: &Uri, proto: &str) -> String {
    let target = if method.eq_ignore_ascii_case("CONNECT") {
        uri_host_port(url)
    } else {
        kage_rewrite::request_uri(url)
    };
    // Room for the fields of an ordinary request.
    let mut head = String::with_capacity(target.len() + 512);
    for part in [method, " ", target, " ", proto, "\n"] {
        head.push_str(part);
    }
    head
}

fn status_line(status: u16) -> String {
    let mut head = String::with_capacity(512);
    head.push_str("HTTP ");
    head.push_str(&status.to_string());
    head.push('\n');
    head
}

fn without_userinfo(authority: &str) -> &str {
    authority.rsplit('@').next().unwrap_or_default()
}

/// Appends the lines of `headers` in their order.
fn push_fields(head: &mut String, headers: &http::HeaderMap) {
    for (k, v) in headers {
        push_field(head, k.as_str(), v.as_bytes());
    }
}

/// Appends one `Name: value` line, the name in Title-Case (as [`kage_http::canonical_key`]).
fn push_field(head: &mut String, name: &str, value: &[u8]) {
    let mut upper = true;
    for c in name.chars() {
        head.push(if upper {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        });
        upper = c == '-';
    }
    head.push_str(": ");
    head.push_str(&String::from_utf8_lossy(value));
    head.push('\n');
}

/// Reads a row of [`META_COLS`](super::versions::META_COLS).
pub(crate) fn scan_exchange_meta(r: &rusqlite::Row<'_>) -> rusqlite::Result<ExchangeMeta> {
    let marks = Marks::from_bits(r.get(15)?);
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
        rewritten: !marks.edited.is_empty(),
        edited: marks.edited,
        dropped: marks.dropped,
        original_only: marks.original_only,
        masked: marks.masked,
        origin: row_string(r, 10)?,
        tag: row_string(r, 11)?,
        parent_id: row_string(r, 12)?,
        proto: row_string(r, 13)?,
        ip: row_string(r, 14)?,
    })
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

pub(super) fn assemble_raw(head: &str, body: &[u8], blob: Option<&str>, total: i64) -> String {
    let mut out = String::with_capacity(head.len() + body.len() + 64);
    out.push_str(head);
    out.push('\n');
    out.push_str(&kage_charset::decode(
        kage_charset::head_content_type(head),
        body,
    ));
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
    use http::HeaderMap;
    use kage_engine::Headers;

    use super::*;

    fn request(url: &str, raw_host: &str, order: &[&str], headers: &[(&str, &str)]) -> FlowRequest {
        let mut h = Headers::new();
        for (k, v) in headers {
            h.add(k, v.as_bytes().to_vec());
        }
        let mut r = FlowRequest::new(
            "GET".into(),
            url.parse().expect("uri"),
            "HTTP/2.0".into(),
            h,
            raw_host.into(),
        );
        r.header_order = order.iter().map(|&s| s.to_owned()).collect();
        r
    }

    #[test]
    fn a_standing_head_keeps_the_client_order_and_names_the_host_once() {
        let r = request(
            "https://url.test/a?b=1",
            "stale.test",
            &["X-Test", "Host", "Accept"],
            &[
                ("Accept", "*/*"),
                ("host", "edited.test"),
                ("x-test", "1"),
                ("X-Added", "2"),
            ],
        );
        assert_eq!(
            RequestView::as_it_stands(&r).head,
            "GET /a?b=1 HTTP/2.0\nX-Test: 1\nHost: edited.test\nAccept: */*\nX-Added: 2\n"
        );
        // Without a Host header (HTTP/2's `:authority`) the authority is named.
        let r = request("https://url.test/", "auth.test", &[], &[("X-Test", "1")]);
        assert_eq!(
            RequestView::as_it_stands(&r).head,
            "GET / HTTP/2.0\nHost: auth.test\nX-Test: 1\n"
        );
    }

    #[test]
    fn a_wire_head_puts_host_first_and_keeps_the_order() {
        let mut h = HeaderMap::new();
        h.insert("x-b", "1".parse().expect("value"));
        h.insert("host", "h.test".parse().expect("value"));
        h.append("a", "2".parse().expect("value"));
        h.append("x-b", "3".parse().expect("value"));
        let url: Uri = "http://dialled.test/p".parse().expect("uri");
        let v = RequestView::on_the_wire("PUT", url.clone(), "HTTP/1.1", None, &h);
        assert_eq!(
            v.head,
            "PUT /p HTTP/1.1\nHost: h.test\nX-B: 1\nX-B: 3\nA: 2\n"
        );
        h.remove("host");
        let v = RequestView::on_the_wire("PUT", url, "HTTP/2.0", Some("u@auth.test"), &h);
        assert!(
            v.head.starts_with("PUT /p HTTP/2.0\nHost: auth.test\n"),
            "{}",
            v.head
        );
    }
}

//! Burp Suite "Save items" XML and mitmproxy flow dump import: each request (and its
//! response) is recorded like a HAR entry, with origin `import`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::Uri;
use kage_engine::uri_hostname;
use kage_query::url::template_path;
use kage_rewrite as rewrite;

use super::har::{
    DEFAULT_HAR_MAX_IMPORT_BYTES, DEFAULT_HAR_MAX_IMPORT_ENTRIES, HarImportOptions,
    HarImportResult, ParsedHarExchange, har_exchange_id,
};
use crate::error::{Error, Result};
use crate::store::{Traffic, valid_header_name};

/// Largest Burp XML export read.
pub const MAX_BURP: usize = 512 << 20;
/// Largest mitmproxy dump read.
pub const MAX_MITM: usize = 512 << 20;
/// Deepest tnetstring nesting accepted.
const MAX_DEPTH: usize = 32;

fn invalid(msg: impl Into<String>) -> Error {
    Error::InvalidImport(msg.into())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

fn defaults(opts: &mut HarImportOptions) {
    if opts.max_entries == 0 {
        opts.max_entries = DEFAULT_HAR_MAX_IMPORT_ENTRIES;
    }
    if opts.max_total_bytes <= 0 {
        opts.max_total_bytes = DEFAULT_HAR_MAX_IMPORT_BYTES;
    }
}

/// One side of an exchange as header pairs and a body.
struct Side {
    /// Request: `METHOD target`; response: the status code and reason.
    first: (String, String),
    proto: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// `raw` (an HTTP/1 message) split into its first line's fields, headers and body; a chunked
/// body is de-chunked (left as is when malformed).
fn parse_message(raw: &[u8]) -> std::result::Result<Side, String> {
    let (head, body) = match find(raw, b"\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => match find(raw, b"\n\n") {
            Some(i) => (&raw[..i], &raw[i + 2..]),
            None => (raw, &[][..]),
        },
    };
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default().trim();
    let mut parts = first.splitn(3, ' ');
    let (a, b, c) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        dechunk(body).unwrap_or_else(|| body.to_vec())
    } else {
        body.to_vec()
    };
    // A request line is `METHOD target VERSION`; a status line `VERSION CODE REASON`.
    let side = if a.starts_with("HTTP/") {
        Side {
            first: (b.to_owned(), c.to_owned()),
            proto: a.to_owned(),
            headers,
            body,
        }
    } else {
        Side {
            first: (a.to_owned(), b.to_owned()),
            proto: c.to_owned(),
            headers,
            body,
        }
    };
    Ok(side)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    loop {
        let eol = find(b, b"\r\n")?;
        let size = std::str::from_utf8(&b[..eol]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        b = &b[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

fn header_text(headers: &[(String, String)]) -> std::result::Result<(String, String), String> {
    let mut out = String::new();
    let mut ct = String::new();
    for (k, v) in headers {
        if k.starts_with(':') {
            continue;
        }
        if !valid_header_name(k) {
            return Err(format!("invalid header name {k:?}"));
        }
        if v.contains(['\r', '\n', '\0']) {
            return Err(format!("header {k} contains a line break or NUL byte"));
        }
        if ct.is_empty() && k.eq_ignore_ascii_case("content-type") {
            v.trim().clone_into(&mut ct);
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push('\n');
    }
    Ok((out, ct))
}

/// An exchange from its request (`method`, absolute `url`) and optional response, sent at
/// `ts` (`None`: unknown, recorded at import time; its id stays the same on a re-import).
fn build(
    prefix: &str,
    ts: Option<i64>,
    method: &str,
    url: &str,
    req: &Side,
    resp: Option<&Side>,
) -> std::result::Result<ParsedHarExchange, String> {
    let method = method.trim().to_uppercase();
    if method.is_empty() || !valid_header_name(&method) {
        return Err(format!("invalid request method {method:?}"));
    }
    let u = url
        .trim()
        .parse::<Uri>()
        .ok()
        .filter(|u| !uri_hostname(u).is_empty() && matches!(u.scheme_str(), Some("http" | "https")))
        .ok_or_else(|| format!("invalid request url {url:?}"))?;
    let (req_hdrs, req_ct) = header_text(&req.headers)?;
    let proto = |p: &str| {
        if p.trim().is_empty() {
            "HTTP/1.1".to_owned()
        } else {
            p.trim().to_owned()
        }
    };
    let req_head = format!(
        "{method} {} {}\n{req_hdrs}",
        rewrite::request_uri(&u),
        proto(&req.proto)
    );
    let (status, resp_head, resp_ct, resp_body) = match resp {
        Some(r) => {
            let status: i32 = r
                .first
                .0
                .trim()
                .parse()
                .ok()
                .filter(|s| (0..=999).contains(s))
                .ok_or_else(|| format!("invalid response status {:?}", r.first.0))?;
            let (hdrs, ct) = header_text(&r.headers)?;
            let reason = r.first.1.trim();
            if reason.contains(['\r', '\n', '\0']) {
                return Err("response reason contains control characters".to_owned());
            }
            let line = if reason.is_empty() {
                format!("{} {status}", proto(&r.proto))
            } else {
                format!("{} {status} {reason}", proto(&r.proto))
            };
            (status, format!("{line}\n{hdrs}"), ct, r.body.clone())
        }
        None => (0, String::new(), String::new(), Vec::new()),
    };
    let canonical = u.to_string();
    Ok(ParsedHarExchange {
        id: har_exchange_id(
            prefix,
            ts.unwrap_or(0),
            &method,
            &canonical,
            status,
            &req.body,
            &resp_body,
        ),
        ts: ts.unwrap_or_else(now),
        host: uri_hostname(&u).to_ascii_lowercase(),
        method,
        url_template: template_path(u.path()),
        raw_url: canonical,
        status,
        req_ct,
        resp_ct,
        req_head,
        req_body: req.body.clone(),
        resp_head,
        resp_body,
    })
}

/// `scheme://host[:port]` plus the request target (kept when already absolute).
fn absolute_url(scheme: &str, host: &str, port: u16, target: &str) -> String {
    if target.starts_with("http://") || target.starts_with("https://") {
        return target.to_owned();
    }
    let default = matches!((scheme, port), ("http", 80) | ("https", 443) | (_, 0));
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let target = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    if default {
        format!("{scheme}://{host}{target}")
    } else {
        format!("{scheme}://{host}:{port}{target}")
    }
}

/// An exchange from raw HTTP/1 request and response bytes sent to `scheme://host:port`.
fn from_raw(
    scheme: &str,
    host: &str,
    port: u16,
    ts: Option<i64>,
    req: &[u8],
    resp: Option<&[u8]>,
    prefix: &str,
) -> std::result::Result<ParsedHarExchange, String> {
    let r = parse_message(req)?;
    let resp = resp.map(parse_message).transpose()?;
    let url = absolute_url(scheme, host, port, &r.first.1);
    build(prefix, ts, &r.first.0, &url, &r, resp.as_ref())
}

/// Seconds of a Burp `<time>` (`Mon Jan 01 00:00:00 UTC 2024`, read as UTC).
fn burp_time(t: &str) -> Option<i64> {
    let f: Vec<&str> = t.split_whitespace().collect();
    let [_, mon, day, hms, .., year] = f.as_slice() else {
        return None;
    };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(mon))?;
    let month = time::Month::try_from(u8::try_from(m + 1).ok()?).ok()?;
    let date = time::Date::from_calendar_date(year.parse().ok()?, month, day.parse().ok()?).ok()?;
    let mut hms = hms.split(':').map(|x| x.parse::<u8>());
    let (h, mi, s) = (hms.next()?.ok()?, hms.next()?.ok()?, hms.next()?.ok()?);
    let t = time::Time::from_hms(h, mi, s).ok()?;
    Some(date.with_time(t).assume_utc().unix_timestamp())
}

fn burp_item(
    it: roxmltree::Node<'_, '_>,
) -> (String, std::result::Result<ParsedHarExchange, String>) {
    let child = |name: &str| it.children().find(|n| n.has_tag_name(name));
    let text = |name: &str| {
        child(name)
            .and_then(|n| n.text())
            .unwrap_or_default()
            .trim()
    };
    let url = text("url").to_owned();
    let bytes = |name: &str| -> std::result::Result<Option<Vec<u8>>, String> {
        let Some(n) = child(name) else {
            return Ok(None);
        };
        let t = n.text().unwrap_or_default();
        if n.attribute("base64") == Some("true") {
            let clean: String = t.chars().filter(|c| !c.is_whitespace()).collect();
            STANDARD
                .decode(clean)
                // An empty element (no response recorded) is no message.
                .map(|b| (!b.is_empty()).then_some(b))
                .map_err(|e| format!("{name}: invalid base64: {e}"))
        } else {
            Ok((!t.is_empty()).then(|| t.as_bytes().to_vec()))
        }
    };
    let parsed = (|| {
        let req = bytes("request")?.ok_or("missing request")?;
        let resp = bytes("response")?;
        let scheme = text("protocol").to_ascii_lowercase();
        let scheme = if scheme.is_empty() {
            "https".to_owned()
        } else {
            scheme
        };
        let port = text("port").parse().unwrap_or(0);
        let ts = burp_time(text("time"));
        from_raw(
            &scheme,
            text("host"),
            port,
            ts,
            &req,
            resp.as_deref(),
            "burp",
        )
    })();
    (url, parsed)
}

/// A tnetstring value (mitmproxy's dump format).
#[derive(Debug, Clone, PartialEq)]
enum TNet {
    Bytes(Vec<u8>),
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
    List(Vec<TNet>),
    Dict(Vec<(TNet, TNet)>),
}

impl TNet {
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            Self::Str(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    fn text(&self) -> Option<String> {
        self.bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    fn get(&self, key: &str) -> Option<&TNet> {
        let Self::Dict(d) = self else {
            return None;
        };
        d.iter()
            .find(|(k, _)| k.bytes() == Some(key.as_bytes()))
            .map(|(_, v)| v)
    }

    fn number(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Float(f) => Some(*f),
            _ => None,
        }
    }
}

/// Parses one tnetstring at the start of `input`; returns it and the rest.
fn tnet(input: &[u8], depth: usize) -> std::result::Result<(TNet, &[u8]), String> {
    if depth > MAX_DEPTH {
        return Err(format!("mitm: nested deeper than {MAX_DEPTH}"));
    }
    let colon = input
        .iter()
        .take(13)
        .position(|&b| b == b':')
        .ok_or("mitm: not a tnetstring (no length)")?;
    let len: usize = std::str::from_utf8(&input[..colon])
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or("mitm: bad tnetstring length")?;
    let rest = &input[colon + 1..];
    if len >= rest.len() {
        return Err(format!("mitm: tnetstring length {len} runs past the end"));
    }
    let (data, tag, rest) = (&rest[..len], rest[len], &rest[len + 1..]);
    let text = || std::str::from_utf8(data).map_err(|_| "mitm: tnetstring is not UTF-8".to_owned());
    let v = match tag {
        b',' => TNet::Bytes(data.to_vec()),
        b';' => TNet::Str(text()?.to_owned()),
        b'#' => TNet::Int(text()?.parse().map_err(|_| "mitm: bad integer")?),
        b'^' => TNet::Float(text()?.parse().map_err(|_| "mitm: bad float")?),
        b'!' => TNet::Bool(data == b"true"),
        b'~' => TNet::Null,
        b']' => {
            let mut items = Vec::new();
            let mut d = data;
            while !d.is_empty() {
                let (v, r) = tnet(d, depth + 1)?;
                items.push(v);
                d = r;
            }
            TNet::List(items)
        }
        b'}' => {
            let mut items = Vec::new();
            let mut d = data;
            while !d.is_empty() {
                let (k, r) = tnet(d, depth + 1)?;
                let (v, r) = tnet(r, depth + 1)?;
                items.push((k, v));
                d = r;
            }
            TNet::Dict(items)
        }
        t => return Err(format!("mitm: unknown tnetstring tag {:?}", char::from(t))),
    };
    Ok((v, rest))
}

fn mitm_headers(v: Option<&TNet>) -> Vec<(String, String)> {
    let Some(TNet::List(items)) = v else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|h| match h {
            TNet::List(kv) if kv.len() == 2 => Some((kv[0].text()?, kv[1].text()?)),
            _ => None,
        })
        .collect()
}

fn mitm_body(v: &TNet) -> Vec<u8> {
    v.get("content")
        .or_else(|| v.get("raw_content"))
        .and_then(TNet::bytes)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

fn mitm_flow(f: &TNet) -> (String, std::result::Result<ParsedHarExchange, String>) {
    let Some(req) = f.get("request") else {
        return (String::new(), Err("missing request".to_owned()));
    };
    let s = |v: &TNet, k: &str| v.get(k).and_then(TNet::text).unwrap_or_default();
    let scheme = s(req, "scheme");
    let host = s(req, "host");
    let port = req
        .get("port")
        .and_then(TNet::number)
        .map_or(0, |p| p as u16);
    let url = absolute_url(&scheme, &host, port, &s(req, "path"));
    let ts = req
        .get("timestamp_start")
        .and_then(TNet::number)
        .map(|t| t as i64);
    let side = Side {
        first: (s(req, "method"), String::new()),
        proto: s(req, "http_version"),
        headers: mitm_headers(req.get("headers")),
        body: mitm_body(req),
    };
    let resp = f
        .get("response")
        .filter(|r| **r != TNet::Null)
        .map(|r| Side {
            first: (
                r.get("status_code")
                    .and_then(TNet::number)
                    .map_or_else(String::new, |c| (c as i64).to_string()),
                s(r, "reason"),
            ),
            proto: s(r, "http_version"),
            headers: mitm_headers(r.get("headers")),
            body: mitm_body(r),
        });
    let parsed = build("mitm", ts, &side.first.0, &url, &side, resp.as_ref());
    (url, parsed)
}

impl Traffic {
    /// Imports a Burp Suite items export (Proxy history or Target "Save selected items"),
    /// request and response raw or base64; ids already recorded are skipped.
    pub fn import_burp(&self, raw: &[u8], mut opts: HarImportOptions) -> Result<HarImportResult> {
        defaults(&mut opts);
        if raw.len() > MAX_BURP {
            return Err(invalid(format!("burp: file over {MAX_BURP} bytes")));
        }
        let text = std::str::from_utf8(raw).map_err(|_| invalid("burp: not UTF-8 XML"))?;
        // Burp's DTD declares elements only; entities could expand a small file into
        // gigabytes.
        if text.contains("<!ENTITY") {
            return Err(invalid("burp: entity declarations are not supported"));
        }
        let doc = roxmltree::Document::parse_with_options(
            text,
            roxmltree::ParsingOptions {
                allow_dtd: true,
                nodes_limit: 4_000_000,
                ..roxmltree::ParsingOptions::default()
            },
        )
        .map_err(|e| invalid(format!("burp: {e}")))?;
        let root = doc.root_element();
        if !root.has_tag_name("items") {
            return Err(invalid("burp: not a Burp items export"));
        }
        let items: Vec<_> = root.children().filter(|n| n.has_tag_name("item")).collect();
        if items.len() > opts.max_entries {
            return Err(invalid(format!(
                "burp: {} items, exceeding the limit of {}",
                items.len(),
                opts.max_entries
            )));
        }
        self.flush();
        let total = items.len();
        let parsed = items.into_iter().enumerate().map(|(i, it)| {
            let (url, p) = burp_item(it);
            (i, url, p)
        });
        Ok(self.import_parsed(parsed, total, &opts))
    }

    /// Imports a mitmproxy flow dump (`mitmdump -w`): its HTTP flows; ids already recorded are
    /// skipped.
    pub fn import_mitm(&self, raw: &[u8], mut opts: HarImportOptions) -> Result<HarImportResult> {
        defaults(&mut opts);
        if raw.len() > MAX_MITM {
            return Err(invalid(format!("mitm: file over {MAX_MITM} bytes")));
        }
        let mut flows = Vec::new();
        let mut rest = raw;
        while !rest.iter().all(u8::is_ascii_whitespace) {
            let (v, r) = tnet(rest, 0).map_err(invalid)?;
            if v.get("type").and_then(TNet::text).as_deref() == Some("http") {
                if flows.len() == opts.max_entries {
                    return Err(invalid(format!(
                        "mitm: more than {} flows",
                        opts.max_entries
                    )));
                }
                flows.push(v);
            }
            rest = r;
        }
        if flows.is_empty() && !raw.is_empty() {
            return Err(invalid("mitm: no HTTP flows in the dump"));
        }
        self.flush();
        let total = flows.len();
        let parsed = flows.iter().enumerate().map(|(i, f)| {
            let (url, p) = mitm_flow(f);
            (i, url, p)
        });
        Ok(self.import_parsed(parsed, total, &opts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(t: &TNet) -> Vec<u8> {
        let (data, tag): (Vec<u8>, u8) = match t {
            TNet::Bytes(b) => (b.clone(), b','),
            TNet::Str(s) => (s.as_bytes().to_vec(), b';'),
            TNet::Int(i) => (i.to_string().into_bytes(), b'#'),
            TNet::Float(f) => (f.to_string().into_bytes(), b'^'),
            TNet::Bool(b) => (b.to_string().into_bytes(), b'!'),
            TNet::Null => (Vec::new(), b'~'),
            TNet::List(items) => (items.iter().flat_map(enc).collect(), b']'),
            TNet::Dict(items) => (
                items
                    .iter()
                    .flat_map(|(k, v)| [enc(k), enc(v)].concat())
                    .collect(),
                b'}',
            ),
        };
        let mut out = format!("{}:", data.len()).into_bytes();
        out.extend(data);
        out.push(tag);
        out
    }

    fn b(s: &str) -> TNet {
        TNet::Bytes(s.as_bytes().to_vec())
    }

    fn dict(items: &[(&str, TNet)]) -> TNet {
        TNet::Dict(items.iter().map(|(k, v)| (b(k), v.clone())).collect())
    }

    /// A mitmproxy flow `GET https://m.test/p?q=1` answered 200.
    fn flow(path: &str) -> TNet {
        let headers = |pairs: &[(&str, &str)]| {
            TNet::List(
                pairs
                    .iter()
                    .map(|(k, v)| TNet::List(vec![b(k), b(v)]))
                    .collect(),
            )
        };
        dict(&[
            ("type", TNet::Str("http".into())),
            (
                "request",
                dict(&[
                    ("method", b("GET")),
                    ("scheme", b("https")),
                    ("host", TNet::Str("m.test".into())),
                    ("port", TNet::Int(443)),
                    ("path", b(path)),
                    ("http_version", b("HTTP/1.1")),
                    ("headers", headers(&[("Host", "m.test")])),
                    ("content", b("")),
                    ("timestamp_start", TNet::Float(1_700_000_000.5)),
                ]),
            ),
            (
                "response",
                dict(&[
                    ("status_code", TNet::Int(200)),
                    ("reason", b("OK")),
                    ("http_version", b("HTTP/1.1")),
                    ("headers", headers(&[("Content-Type", "text/plain")])),
                    ("content", b("hello")),
                ]),
            ),
        ])
    }

    #[test]
    fn imports_record_once_and_refuse_other_documents() {
        let dir = std::env::temp_dir().join(format!("kage-foreign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        let dump = [enc(&flow("/a")), enc(&flow("/b"))].concat();
        let first = tr
            .import_mitm(&dump, HarImportOptions::default())
            .expect("mitm");
        assert_eq!((first.imported, first.skipped), (2, 0));
        let again = tr
            .import_mitm(&dump, HarImportOptions::default())
            .expect("mitm again");
        assert_eq!(
            (again.imported, again.skipped),
            (0, 2),
            "same flows are skipped"
        );
        let xml = "<items><item><url>https://b.test/</url><host>b.test</host><port>443</port><protocol>https</protocol><request>GET / HTTP/1.1\nHost: b.test\n\n</request></item></items>";
        let burp = tr
            .import_burp(xml.as_bytes(), HarImportOptions::default())
            .expect("burp");
        assert_eq!(burp.imported, 1);
        let dup = tr
            .import_burp(xml.as_bytes(), HarImportOptions::default())
            .expect("burp again");
        assert_eq!((dup.imported, dup.skipped), (0, 1));
        assert_eq!(tr.count().expect("count"), 3);
        let err = tr
            .import_burp(b"<log/>", HarImportOptions::default())
            .expect_err("not burp");
        assert_eq!(err.to_string(), "burp: not a Burp items export");
        let bomb = br#"<?xml version="1.0"?><!DOCTYPE items [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><items><item><request>&b;</request></item></items>"#;
        let err = tr
            .import_burp(bomb, HarImportOptions::default())
            .expect_err("entities");
        assert_eq!(
            err.to_string(),
            "burp: entity declarations are not supported"
        );
        assert!(tr.import_mitm(b"{}", HarImportOptions::default()).is_err());
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tnetstrings_round_trip_and_refuse_hostile_input() {
        let v = TNet::List(vec![
            TNet::Int(-3),
            TNet::Bool(true),
            TNet::Null,
            TNet::Float(1.5),
            dict(&[("k", TNet::Str("v".into()))]),
        ]);
        let wire = enc(&v);
        let (back, rest) = tnet(&wire, 0).expect("parses");
        assert_eq!((back, rest), (v, &[][..]));
        assert!(tnet(b"99999999999:x,", 0).is_err(), "length past the end");
        assert!(tnet(b"1234567890123456:", 0).is_err(), "length too long");
        let mut deep = TNet::Null;
        for _ in 0..40 {
            deep = TNet::List(vec![deep]);
        }
        let err = tnet(&enc(&deep), 0).expect_err("too deep");
        assert!(err.contains("deeper"), "{err}");
    }

    #[test]
    fn mitm_flows_become_exchanges() {
        let f = flow("/p?q=1");
        let (url, p) = mitm_flow(&f);
        assert_eq!(url, "https://m.test/p?q=1");
        let p = p.expect("valid flow");
        assert_eq!(
            (p.method.as_str(), p.status, p.ts),
            ("GET", 200, 1_700_000_000)
        );
        assert_eq!(p.resp_body, b"hello");
        assert!(p.id.starts_with("mitm-"), "{}", p.id);
        assert!(
            p.req_head
                .starts_with("GET /p?q=1 HTTP/1.1\nHost: m.test\n"),
            "{}",
            p.req_head
        );
        assert_eq!(p.resp_ct, "text/plain");
    }

    #[test]
    fn burp_items_parse_with_a_dtd_and_mixed_encodings() {
        let req = STANDARD.encode("POST /login HTTP/1.1\r\nHost: b.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n0\r\n\r\n");
        let xml = format!(
            r#"<?xml version="1.0"?>
<!DOCTYPE items [<!ELEMENT items (item*)>]>
<items burpVersion="2024.1">
  <item>
    <time>Mon Jan 01 10:20:30 UTC 2024</time>
    <url><![CDATA[https://b.test/login]]></url>
    <host ip="10.0.0.1">b.test</host>
    <port>8443</port>
    <protocol>https</protocol>
    <request base64="true"><![CDATA[{req}]]></request>
    <response base64="false"><![CDATA[HTTP/1.1 302 Found
Location: /home

]]></response>
  </item>
  <item><url>https://b.test/x</url><host>b.test</host><port>443</port><protocol>https</protocol></item>
  <item><url>https://b.test/t</url><host>b.test</host><port>443</port><protocol>https</protocol><request base64="true"><![CDATA[{req}]]></request><response base64="true"></response></item>
</items>"#
        );
        let doc = roxmltree::Document::parse_with_options(
            &xml,
            roxmltree::ParsingOptions {
                allow_dtd: true,
                ..roxmltree::ParsingOptions::default()
            },
        )
        .expect("xml");
        let items: Vec<_> = doc
            .root_element()
            .children()
            .filter(|n| n.has_tag_name("item"))
            .collect();
        let (url, p) = burp_item(items[0]);
        assert_eq!(url, "https://b.test/login");
        let p = p.expect("valid item");
        assert_eq!(p.raw_url, "https://b.test:8443/login");
        assert_eq!((p.status, p.ts), (302, 1_704_104_430));
        assert_eq!(p.req_body, b"a=1", "de-chunked");
        assert!(
            p.resp_head
                .starts_with("HTTP/1.1 302 Found\nLocation: /home\n"),
            "{}",
            p.resp_head
        );
        assert_eq!(
            burp_item(items[1]).1.err().as_deref(),
            Some("missing request")
        );
        let timed_out = burp_item(items[2])
            .1
            .expect("a request without a response imports");
        assert_eq!(timed_out.status, 0);
    }
}

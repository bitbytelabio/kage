//! Turning table rows into exchanges for the `kage-proxy` traffic store.

#[cfg(feature = "proxy")]
use std::collections::BTreeMap;

#[cfg(feature = "proxy")]
use kage_proxy::{ExternalExchange, RawExchange};

use crate::record::TableRow;
use kage_wire::http1::split_message;

/// Raw-wire capture extracted from a [`TableRow`]: exact body bytes (no lossy UTF-8 decoding),
/// ordered and possibly repeated headers, verbatim `request_head_raw` (`\r\n` -> `\n`), and an
/// `http::Uri`-safe URL (falling back to `"{endpoint}/"` when a fuzzed request target fails URI
/// validation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCapture {
    pub method: String,
    pub url: String,
    pub status: i32,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Vec<u8>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Vec<u8>,
    pub request_head_raw: String,
}

#[cfg(feature = "proxy")]
fn headers(fields: &[(&[u8], &[u8])]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, value) in fields {
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        if name.is_empty() || name.starts_with(':') {
            continue;
        }
        map.insert(name, String::from_utf8_lossy(value).into_owned());
    }
    map
}

fn raw_headers(fields: &[(&[u8], &[u8])]) -> Vec<(String, String)> {
    fields
        .iter()
        .filter_map(|(name, value)| {
            let name = String::from_utf8_lossy(name).into_owned();
            if name.is_empty() || name.starts_with(':') {
                return None;
            }
            Some((name, String::from_utf8_lossy(value).into_owned()))
        })
        .collect()
}

/// Whether `suffix` (starting with `/`) contains only bytes accepted by `http::Uri`'s path/query
/// parser (`http` crate's `URI_CHARS`: `0x21..=0x7E` excluding `<`, `>`, `` ` ``).
fn is_valid_uri_path_and_query(suffix: &str) -> bool {
    suffix.starts_with('/')
        && suffix
            .bytes()
            .all(|b| matches!(b, 0x21..=0x7E) && !matches!(b, b'<' | b'>' | b'`'))
}

fn endpoint_url(endpoint: &str, target: &str) -> String {
    // The connection went to `endpoint`, whatever authority an absolute-form target names:
    // record that, keeping only the target's path and query.
    let abs_rest = target
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &target[7..])
        .or_else(|| {
            target
                .get(..8)
                .filter(|p| p.eq_ignore_ascii_case("https://"))
                .map(|_| &target[8..])
        });
    let suffix = match abs_rest {
        Some(rest) => match rest.find(['/', '?']).map(|i| &rest[i..]) {
            Some(path) if path.starts_with('/') => std::borrow::Cow::Borrowed(path),
            Some(query) => std::borrow::Cow::Owned(format!("/{query}")),
            None => std::borrow::Cow::Borrowed("/"),
        },
        None if target == "*" => std::borrow::Cow::Borrowed("/"),
        None if target.starts_with('/') => std::borrow::Cow::Borrowed(target),
        None if target.starts_with('?') => std::borrow::Cow::Owned(format!("/{target}")),
        None => std::borrow::Cow::Borrowed("/"),
    };
    // The placeholder of a hidden secret is no reason to lose the URL.
    let suffix = suffix.replace("<sensitive>", "%3Csensitive%3E");
    if is_valid_uri_path_and_query(&suffix) {
        format!("{endpoint}{suffix}")
    } else {
        format!("{endpoint}/")
    }
}

impl TableRow {
    /// The exchange to record for this row; `None` when the request failed or the request has
    /// no complete head.
    #[cfg(feature = "proxy")]
    pub fn to_external(&self) -> Option<ExternalExchange> {
        if self.error.is_some() {
            return None;
        }
        // Rows are Latin-1 decoded: each char is one wire byte.
        let request: Vec<u8> = self.request.chars().map(|c| c as u8).collect();
        let response: Vec<u8> = self.response.as_ref()?.chars().map(|c| c as u8).collect();
        let (start, req_headers, req_body) = split_message(&request)?;
        let start = String::from_utf8_lossy(start);
        let mut tokens = start.split(' ');
        let method = tokens.next().unwrap_or_default().to_owned();
        let target = tokens.next().unwrap_or("/");
        let url = endpoint_url(&self.endpoint, target);
        let (resp_headers, resp_body) = match split_message(&response) {
            Some((_, h, body)) => (headers(&h), &response[body..]),
            None => (BTreeMap::new(), &response[response.len()..]),
        };
        Some(ExternalExchange {
            method,
            url,
            status: i32::try_from(self.status).unwrap_or(0),
            request_headers: headers(&req_headers),
            request_body: String::from_utf8_lossy(&request[req_body..]).into_owned(),
            response_headers: resp_headers,
            response_body: String::from_utf8_lossy(resp_body).into_owned(),
        })
    }

    /// Raw-wire capture preserving exact body bytes, repeated headers, and the verbatim
    /// `request_head_raw` (with `\r\n` normalized to `\n`), falling back to `"{endpoint}/"` if a
    /// fuzzed request target would not parse as an `http::Uri`.
    pub fn to_raw_capture(&self) -> Option<RawCapture> {
        if self.error.is_some() {
            return None;
        }
        // Rows are Latin-1 decoded: each char is one wire byte.
        let request: Vec<u8> = self.request.chars().map(|c| c as u8).collect();
        let response: Vec<u8> = self.response.as_ref()?.chars().map(|c| c as u8).collect();
        let (start, req_headers, req_body) = split_message(&request)?;
        let head_raw = &request[..req_body];
        let head_trimmed = head_raw
            .strip_suffix(b"\r\n")
            .or_else(|| head_raw.strip_suffix(b"\n"))
            .unwrap_or(head_raw);
        let request_head_raw = String::from_utf8_lossy(head_trimmed).replace("\r\n", "\n");
        let start = String::from_utf8_lossy(start);
        let mut tokens = start.split(' ');
        let method = tokens.next().unwrap_or_default().to_owned();
        let target = tokens.next().unwrap_or("/");
        let url = endpoint_url(&self.endpoint, target);
        let (resp_headers, resp_body) = match split_message(&response) {
            Some((_, h, body)) => (raw_headers(&h), &response[body..]),
            None => (Vec::new(), &response[response.len()..]),
        };
        Some(RawCapture {
            method,
            url,
            status: i32::try_from(self.status).unwrap_or(0),
            request_headers: raw_headers(&req_headers),
            request_body: request[req_body..].to_vec(),
            response_headers: resp_headers,
            response_body: resp_body.to_vec(),
            request_head_raw,
        })
    }

    /// Raw-wire exchange for `kage_proxy::Traffic::record_raw`, built from [`Self::to_raw_capture`].
    #[cfg(feature = "proxy")]
    pub fn to_raw(&self) -> Option<RawExchange> {
        let raw = self.to_raw_capture()?;
        Some(RawExchange {
            method: raw.method,
            url: raw.url,
            status: raw.status,
            request_headers: raw.request_headers,
            request_body: raw.request_body,
            response_headers: raw.response_headers,
            response_body: raw.response_body,
            request_head_raw: Some(raw.request_head_raw),
            release: self.release.clone().map(Into::into),
            ..RawExchange::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(request_target: &str) -> TableRow {
        TableRow {
            id: 0,
            words: Vec::new(),
            label: String::new(),
            status: 200,
            word_count: 0,
            line_count: 0,
            length: 0,
            ttfb_us: 0,
            ttlb_us: 0,
            connection_id: String::new(),
            interesting: false,
            error: None,
            endpoint: "https://shop.example:443".to_owned(),
            request: format!("GET {request_target} HTTP/1.1\r\nHost: shop.example\r\n\r\n"),
            response: Some("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_owned()),
            hops: Vec::new(),
            release: None,
        }
    }

    #[cfg(feature = "proxy")]
    #[test]
    fn url_is_always_the_connected_endpoint() {
        for (target, want) in [
            ("/a?b=1", "https://shop.example:443/a?b=1"),
            (
                "https://other.example/admin?x=1",
                "https://shop.example:443/admin?x=1",
            ),
            ("http://other.example?x=1", "https://shop.example:443/?x=1"),
            ("http://other.example", "https://shop.example:443/"),
        ] {
            let ex = row(target).to_external().expect("exchange");
            assert_eq!(ex.url, want, "target {target}");
        }
    }

    #[cfg(feature = "proxy")]
    #[test]
    fn failed_rows_are_not_recorded() {
        let mut r = row("/");
        r.error = Some("connect: refused".to_owned());
        assert!(r.to_external().is_none());
        assert!(r.to_raw().is_none());
    }

    #[test]
    fn uri_validator_matches_http_uri_for_all_ascii_bytes() {
        let mut diffs = Vec::new();
        for b in 0u8..=127 {
            let suffix = format!("/x{}", char::from(b));
            let url = format!("https://shop.example:443{suffix}");
            let http_ok = url.parse::<http::Uri>().is_ok();
            let ours = is_valid_uri_path_and_query(&suffix);
            if ours != http_ok {
                diffs.push((b, char::from(b), ours, http_ok));
            }
        }
        assert!(
            diffs.is_empty(),
            "mismatches (byte, char, ours, http_ok): {diffs:?}"
        );
        assert!(is_valid_uri_path_and_query("/a?b=1#frag"));
        assert!(
            "https://shop.example:443/a?b=1#frag"
                .parse::<http::Uri>()
                .is_ok()
        );
        assert!(!is_valid_uri_path_and_query("/\u{00ff}"));
    }

    #[test]
    fn to_raw_capture_preserves_binary_repeated_headers_head_lf_only_and_fallback_url() {
        use kage_wire::bytes::latin1_decode;

        // Standard endpoint URL mapping.
        for (target, want) in [
            ("/a?b=1", "https://shop.example:443/a?b=1"),
            (
                "https://other.example/admin?x=1",
                "https://shop.example:443/admin?x=1",
            ),
            ("http://other.example?x=1", "https://shop.example:443/?x=1"),
            ("http://other.example", "https://shop.example:443/"),
        ] {
            let cap = row(target).to_raw_capture().expect("raw capture");
            assert_eq!(cap.url, want, "target {target}");
        }

        // Failed rows return None.
        let mut failed = row("/");
        failed.error = Some("connect: refused".to_owned());
        assert!(failed.to_raw_capture().is_none());

        // LF-only request, repeated headers, non-UTF-8 binary bodies, malformed response header.
        let mut req_bytes =
            b"POST /items HTTP/1.1\nHost: shop.example\nX-Dup: one\nX-Dup: two\n\n".to_vec();
        let req_bin = [0xff, 0x00, 0xfe, 0x80];
        req_bytes.extend_from_slice(&req_bin);
        let mut resp_bytes =
            b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nBad Header: v\r\n\r\n"
                .to_vec();
        let resp_bin = [0x89, 0x50, 0x4e, 0x47, 0xff, 0x00];
        resp_bytes.extend_from_slice(&resp_bin);

        let mut r = row("/");
        r.request = latin1_decode(&req_bytes);
        r.response = Some(latin1_decode(&resp_bytes));
        let cap = r.to_raw_capture().expect("lf-only binary capture");
        assert_eq!(cap.method, "POST");
        assert_eq!(cap.url, "https://shop.example:443/items");
        assert_eq!(cap.request_body, req_bin);
        assert_eq!(cap.response_body, resp_bin);
        assert_eq!(
            cap.request_headers,
            vec![
                ("Host".to_owned(), "shop.example".to_owned()),
                ("X-Dup".to_owned(), "one".to_owned()),
                ("X-Dup".to_owned(), "two".to_owned()),
            ]
        );
        assert_eq!(
            cap.response_headers,
            vec![
                ("Set-Cookie".to_owned(), "a=1".to_owned()),
                ("Set-Cookie".to_owned(), "b=2".to_owned()),
                ("Bad Header".to_owned(), "v".to_owned()),
            ]
        );
        assert_eq!(
            cap.request_head_raw,
            "POST /items HTTP/1.1\nHost: shop.example\nX-Dup: one\nX-Dup: two\n"
        );

        // Fuzzed non-token method + invalid URI target falls back to endpoint/ while keeping exact raw head.
        let mut fuzzed = row("/");
        fuzzed.request = "\t /bad<script> HTTP/1.1\r\nHost: shop.example\r\n\r\n".to_owned();
        let cap = fuzzed.to_raw_capture().expect("fuzzed capture");
        assert_eq!(cap.method, "\t");
        assert_eq!(cap.url, "https://shop.example:443/");
        assert!(cap.url.parse::<http::Uri>().is_ok());
        assert_eq!(
            cap.request_head_raw,
            "\t /bad<script> HTTP/1.1\nHost: shop.example\n"
        );

        for bad_target in ["/a<b", "/a`b", "/a\x00b", "relative-no-slash", "/\u{00ff}"] {
            let cap = row(bad_target)
                .to_raw_capture()
                .expect("bad target capture");
            assert_eq!(
                cap.url, "https://shop.example:443/",
                "target {bad_target:?}"
            );
            assert!(cap.url.parse::<http::Uri>().is_ok());
        }
    }
}

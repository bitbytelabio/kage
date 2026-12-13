//! Turning table rows into exchanges for the `kage-proxy` traffic store.

use std::collections::BTreeMap;

use kage_proxy::ExternalExchange;

use crate::record::TableRow;
use kage_wire::http1::split_message;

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

impl TableRow {
    /// The exchange to record for this row; `None` when the request failed or the request has
    /// no complete head.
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
        let url = match abs_rest {
            Some(rest) => match rest.find(['/', '?']).map(|i| &rest[i..]) {
                Some(path) if path.starts_with('/') => format!("{}{path}", self.endpoint),
                Some(query) => format!("{}/{query}", self.endpoint),
                None => format!("{}/", self.endpoint),
            },
            None if target == "*" => format!("{}/", self.endpoint),
            None => format!("{}{target}", self.endpoint),
        };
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
        }
    }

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

    #[test]
    fn failed_rows_are_not_recorded() {
        let mut r = row("/");
        r.error = Some("connect: refused".to_owned());
        assert!(r.to_external().is_none());
    }
}

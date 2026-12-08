//! Ingests externally captured exchanges through the same
//! spill/blob/index/FTS path as proxy traffic.

use std::collections::BTreeMap;

use crate::natural_key::template_path;
use http::Uri;
use kage_mitm::uri_hostname;
use kage_rewrite as rewrite;
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::error::{Error, Result};
use crate::store::{Traffic, header_lines_map, unix_now, valid_header_name};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalExchange {
    pub method: String,
    pub url: String,
    pub status: i32,
    #[serde(rename = "requestHeaders", default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(rename = "requestBody", default)]
    pub request_body: String,
    #[serde(rename = "responseHeaders", default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(rename = "responseBody", default)]
    pub response_body: String,
}

/// One exchange with binary-safe bodies and ordered (possibly repeated) headers, for
/// [`Traffic::record_raw`].
#[derive(Debug, Clone, Default)]
pub struct RawExchange {
    pub method: String,
    pub url: String,
    pub status: i32,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Vec<u8>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Vec<u8>,
}

impl Traffic {
    /// Stores an externally captured exchange through the same spill/blob/index path as proxy traffic.
    pub fn record_external(&self, e: ExternalExchange) -> Result<()> {
        self.record_raw(RawExchange {
            method: e.method,
            url: e.url,
            status: e.status,
            request_headers: e.request_headers.into_iter().collect(),
            request_body: e.request_body.into_bytes(),
            response_headers: e.response_headers.into_iter().collect(),
            response_body: e.response_body.into_bytes(),
        })
        .map(drop)
    }

    /// Stores an exchange with binary bodies like [`Traffic::record_external`] and returns its id.
    pub fn record_raw(&self, e: RawExchange) -> Result<String> {
        // Kept byte for byte like a proxied target (`http::Uri`), not normalized.
        let u = match e.url.parse::<Uri>() {
            Ok(u) if !uri_hostname(&u).is_empty() => u,
            _ => return Err(Error::InvalidUrl { url: e.url }),
        };
        let method = e.method.trim().to_uppercase();
        if method.is_empty() {
            return Err(Error::EmptyMethod { url: e.url });
        }
        if !valid_header_name(&method) {
            return Err(Error::InvalidMethod { method: e.method });
        }
        validate_external_headers(&e.request_headers)?;
        validate_external_headers(&e.response_headers)?;
        let status = if e.status == 0 { 200 } else { e.status };
        let req_headers = to_header_map(&e.request_headers);
        let resp_headers = to_header_map(&e.response_headers);

        let host = uri_hostname(&u);
        let req_head = format!(
            "{method} {} HTTP/1.1\n{}",
            rewrite::request_uri(&u),
            header_lines_map(&req_headers)
        );
        let resp_head = format!("HTTP {status}\n{}", header_lines_map(&resp_headers));
        let first = |m: &BTreeMap<String, Vec<String>>| {
            m.get("content-type")
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default()
        };
        let req_ct = first(&req_headers);
        let resp_ct = first(&resp_headers);

        let _guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let req_b = self.spill(&e.request_body, &req_ct);
        let resp_b = self.spill(&e.response_body, &resp_ct);

        let now = unix_now();
        let id = self.new_exchange_id(now);
        let raw_url = u.to_string();
        let tmpl = template_path(u.path());

        if let Err(err) = self.insert_exchange(
            &id,
            now,
            host,
            &method,
            &tmpl,
            &raw_url,
            status,
            &resp_ct,
            e.request_body.len(),
            e.response_body.len(),
            &req_head,
            &req_b,
            &resp_head,
            &resp_b,
        ) {
            error!(url = %raw_url, err = %err, "[traffic] failed to ingest external exchange");
            return Err(err.into());
        }
        Ok(id)
    }
}

fn validate_external_headers(h: &[(String, String)]) -> Result<()> {
    for (k, v) in h {
        if !valid_header_name(k) {
            return Err(Error::InvalidHeaderName { name: k.clone() });
        }
        if v.contains(['\r', '\n', '\0']) {
            return Err(Error::HeaderLineBreak { name: k.clone() });
        }
    }
    Ok(())
}

/// Groups headers by lowercase name, keeping repeated values in order.
fn to_header_map(pairs: &[(String, String)]) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in pairs {
        m.entry(k.to_ascii_lowercase()).or_default().push(v.clone());
    }
    m
}

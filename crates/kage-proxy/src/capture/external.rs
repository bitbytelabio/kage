//! Ingests externally captured exchanges through the same
//! spill/blob/index/FTS path as proxy traffic.

use std::collections::BTreeMap;

use http::Uri;
use kage_engine::uri_hostname;
use kage_query::url::template_path;
use kage_rewrite as rewrite;
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::error::{Error, Result};
use crate::store::{
    ExchangeEvent, RecordMeta, RecordTiming, StoredFp, Traffic, header_lines_map, unix_now,
    valid_header_name,
};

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
    /// `exchanges.origin` (`crate::origin`); empty records `api`.
    pub origin: String,
    /// Source tag the exchange is attributed to; empty if none.
    pub tag: String,
    /// The exchange this one was derived from; empty if none.
    pub parent_id: String,
    /// The request head exactly as sent (request line plus header lines). When set it is
    /// stored verbatim instead of one rebuilt from `request_headers`, and the exchange is
    /// recorded as observed: no method or header-name checks, status 0 kept, CR/LF/NUL in
    /// header names and values stored escaped (a raw replay may send or receive malformed
    /// messages on purpose).
    pub request_head_raw: Option<String>,
    /// HTTP version of the request (`HTTP/1.1`, `HTTP/2`, `HTTP/3`); empty derives from the
    /// request head's start line.
    pub proto: String,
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
            ..RawExchange::default()
        })
        .map(drop)
    }

    /// Stores an exchange with binary bodies like [`Traffic::record_external`] and returns its id.
    pub fn record_raw(&self, e: RawExchange) -> Result<String> {
        self.record_raw_with_fp(e, None)
    }

    /// [`Traffic::record_raw`], linking the exchange to the client fingerprint it was sent
    /// with.
    pub(crate) fn record_raw_with_fp(
        &self,
        e: RawExchange,
        fp: Option<StoredFp>,
    ) -> Result<String> {
        // Kept byte for byte like a proxied target (`http::Uri`), not normalized.
        let u = match e.url.parse::<Uri>() {
            Ok(u) if !uri_hostname(&u).is_empty() => u,
            _ => return Err(Error::InvalidUrl { url: e.url }),
        };
        // A raw replay records what was sent and received, malformed or not.
        let raw = e.request_head_raw.is_some();
        let trimmed_method = e.method.trim();
        let method = if trimmed_method.is_empty() {
            if !raw {
                return Err(Error::EmptyMethod { url: e.url });
            }
            head_safe(&e.method).into_owned()
        } else {
            trimmed_method.to_uppercase()
        };
        if !raw {
            if !valid_header_name(&method) {
                return Err(Error::InvalidMethod { method: e.method });
            }
            validate_external_headers(&e.request_headers)?;
            validate_external_headers(&e.response_headers)?;
        }
        let status = if e.status == 0 && !raw { 200 } else { e.status };
        let req_headers = to_header_map(&e.request_headers);
        let resp_headers = to_header_map(&e.response_headers);

        let host = uri_hostname(&u).to_ascii_lowercase();
        let req_head = match &e.request_head_raw {
            Some(raw) => raw.clone(),
            None => format!(
                "{method} {} HTTP/1.1\n{}",
                rewrite::request_uri(&u),
                header_lines_map(&req_headers)
            ),
        };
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
        let proto = if e.proto.trim().is_empty() {
            crate::store::head_proto(&req_head).to_owned()
        } else {
            e.proto.trim().to_owned()
        };
        let meta = RecordMeta {
            origin: if e.origin.is_empty() {
                crate::origin::API.to_owned()
            } else {
                e.origin
            },
            tag: e.tag,
            parent_id: e.parent_id,
            fp,
            replay_tx: None,
            annotation: Default::default(),
            proto: proto.clone(),
            ip: String::new(),
            timing: RecordTiming::default(),
        };

        if let Err(err) = self.insert_exchange(
            &id,
            now,
            &host,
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
            &meta,
        ) {
            error!(url = %raw_url, err = %err, "[traffic] failed to ingest external exchange");
            return Err(err.into());
        }
        drop(_guard);
        self.emit(ExchangeEvent {
            id: id.clone(),
            ts: now,
            tag: meta.tag,
            origin: meta.origin,
            parent_id: meta.parent_id,
            proto,
            host: host.to_owned(),
            method,
            url: raw_url,
            url_template: tmpl,
            status,
            content_type: resp_ct,
            resp_len: e.response_body.len() as i64,
            ..ExchangeEvent::default()
        });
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
        m.entry(head_safe(k).to_ascii_lowercase())
            .or_default()
            .push(head_safe(v).into_owned());
    }
    m
}

/// `s` with CR, LF and NUL spelled `\r`, `\n`, `\0`: a stored head holds one header per line.
fn head_safe(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains(['\r', '\n', '\0']) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrafficOptions;

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kage-ext-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn raw_accepts_whitespace_and_empty_methods_and_emits_proto() {
        let dir = tmp_dir("raw-ws-proto");
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let mut evs = tr.subscribe();

        // Non-raw rejects whitespace-only method.
        let err = tr
            .record_raw(RawExchange {
                method: "\t".into(),
                url: "https://a.test/".into(),
                ..RawExchange::default()
            })
            .expect_err("non-raw whitespace method must fail");
        assert!(matches!(err, Error::EmptyMethod { .. }));

        // Raw accepts tab, form-feed, and empty methods, preserving head_safe(&method).
        for (m, expected) in [("\t", "\t"), ("\x0c", "\x0c"), ("", ""), ("\r\n", "\\r\\n")] {
            let id = tr
                .record_raw(RawExchange {
                    method: m.into(),
                    url: "https://a.test/ws".into(),
                    status: 200,
                    request_head_raw: Some(format!("{m} /ws HTTP/1.1\nHost: a.test\n")),
                    ..RawExchange::default()
                })
                .expect("raw whitespace/empty method must record");
            let meta = tr.meta(&id).expect("meta");
            assert_eq!(meta.method, expected);
            let ev = evs.try_recv().expect("event");
            assert_eq!(ev.id, id);
            assert_eq!(ev.method, expected);
        }

        // Explicit proto propagates to both SQLite and live ExchangeEvent.
        let id = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://a.test/h2".into(),
                status: 200,
                request_head_raw: Some("GET /h2 HTTP/2\nHost: a.test\n".into()),
                proto: "HTTP/2".into(),
                ..RawExchange::default()
            })
            .expect("record h2");
        assert_eq!(tr.meta(&id).expect("meta").proto, "HTTP/2");
        let ev = evs.try_recv().expect("h2 event");
        assert_eq!(ev.id, id);
        assert_eq!(ev.proto, "HTTP/2");

        // Derived proto from non-raw request head also populates ExchangeEvent.proto.
        let id_h1 = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://a.test/h1".into(),
                status: 200,
                ..RawExchange::default()
            })
            .expect("record h1");
        assert_eq!(tr.meta(&id_h1).expect("meta").proto, "HTTP/1.1");
        let ev_h1 = evs.try_recv().expect("h1 event");
        assert_eq!(ev_h1.id, id_h1);
        assert_eq!(ev_h1.proto, "HTTP/1.1");

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! `http://kage/`: a status page the capture proxy answers itself (never dialed, never
//! recorded). It shows the client's source tag, hands out the CA certificate, and compares the
//! browser's TLS / HTTP/2 fingerprint as Kage captured it with what a public TLS echo saw
//! through Kage.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Mutex, Weak};

use kage_engine::{Addon, Flow, FlowResponse, Headers};
use serde_json::{Value, json};

use crate::intercept::TagMap;
use crate::rewrite::flow::flow_fingerprint;
use crate::store::Traffic;

/// The page's address; a browser Kage starts opens it first.
pub const INTERNAL_PAGE_URL: &str = "http://kage/";

/// Hosts the page answers on (plain HTTP, port 80).
const HOSTS: [&str; 2] = ["kage", "kage.localhost"];

/// The TLS echo the page's check fetches through Kage.
const ECHO_HOST: &str = "tls.peet.ws";
const ECHO_PATH: &str = "/api/all";

/// Probe results kept for the page to poll.
const PROBES: usize = 16;

/// Largest decoded echo body read.
const ECHO_MAX: usize = 1 << 20;

const PAGE: &str = include_str!("internal_page.html");

/// Serves `http://kage/` and records the TLS echo probes its check sends.
pub(crate) struct InternalPage {
    t: Weak<Traffic>,
    /// Source tag of each client connection (filled by `Sink`).
    tags: TagMap,
    /// Newest first: `(probe id, result)`.
    probes: Mutex<VecDeque<(String, Value)>>,
}

impl InternalPage {
    pub(crate) fn new(t: Weak<Traffic>, tags: TagMap) -> Self {
        Self {
            t,
            tags,
            probes: Mutex::new(VecDeque::new()),
        }
    }

    fn conn_tag(&self, flow: &Flow) -> String {
        self.tags
            .lock()
            .expect("the tag map is only held for single inserts and reads")
            .get(&flow.conn_context.client_conn.id)
            .cloned()
            .unwrap_or_default()
    }

    fn probe(&self, id: &str) -> Value {
        self.probes
            .lock()
            .expect("probe pushes and reads cannot panic")
            .iter()
            .find(|(p, _)| p == id)
            .map_or_else(|| json!({"pending": true}), |(_, v)| v.clone())
    }

    fn status(&self, flow: &Flow) -> Value {
        let built = cfg!(feature = "browser-fingerprint");
        json!({
            "kage": env!("CARGO_PKG_VERSION"),
            "tag": self.conn_tag(flow),
            "proxy": self.t.upgrade().map(|t| t.proxy_addr()).unwrap_or_default(),
            "fingerprint": {"built": built, "mirror": built && mirroring()},
            "request": {
                "user_agent": flow.request.header.get("User-Agent"),
                "accept_language": flow.request.header.get("Accept-Language"),
                "http": flow.request.proto,
            },
        })
    }

    /// The response for `path` and `query` of a page request.
    fn route(&self, flow: &Flow, path: &str, query: Option<&str>) -> FlowResponse {
        match path {
            "/" => reply(200, "text/html; charset=utf-8", PAGE.as_bytes().to_vec()),
            "/ca.pem" => {
                let pem = self
                    .t
                    .upgrade()
                    .ok_or_else(|| "kage is shutting down".to_owned())
                    .and_then(|t| std::fs::read(t.ca_cert_path()).map_err(|e| e.to_string()));
                match pem {
                    Ok(pem) => {
                        let mut r = reply(200, "application/x-pem-file", pem);
                        r.header.set(
                            "Content-Disposition",
                            r#"attachment; filename="kage-ca.pem""#,
                        );
                        r
                    }
                    Err(e) => reply(
                        500,
                        "text/plain; charset=utf-8",
                        format!("CA certificate unavailable: {e}").into_bytes(),
                    ),
                }
            }
            "/api/status" => json_reply(&self.status(flow)),
            "/api/probe" => {
                let probe = query_param(query, "id")
                    .filter(|id| valid_id(id))
                    .map_or_else(|| json!({"pending": true}), |id| self.probe(id));
                json_reply(&probe)
            }
            _ => reply(404, "text/plain; charset=utf-8", b"not found".to_vec()),
        }
    }
}

#[cfg(feature = "browser-fingerprint")]
fn mirroring() -> bool {
    kage_engine::fingerprint_mirroring()
}

#[cfg(not(feature = "browser-fingerprint"))]
fn mirroring() -> bool {
    false
}

fn reply(status: u16, content_type: &str, body: Vec<u8>) -> FlowResponse {
    let mut header = Headers::new();
    header.set("Content-Type", content_type);
    header.set("Cache-Control", "no-store");
    FlowResponse::with_body(status, header, body)
}

fn json_reply(v: &Value) -> FlowResponse {
    reply(200, "application/json", v.to_string().into_bytes())
}

/// The first value of `key` in a query string (not percent-decoded: ids are alphanumeric).
fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|kv| {
        kv.split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
    })
}

/// A probe id: 1-32 ASCII alphanumerics.
fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// What the TLS echo saw, from its `/api/all` JSON; `None` when the body is not JSON.
fn echo_summary(body: &[u8]) -> Option<Value> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let s = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    Some(json!({
        "ja4": s(&v["tls"]["ja4"]),
        "akamai": s(&v["http2"]["akamai_fingerprint"]),
        "http": s(&v["http_version"]),
        "ip": s(&v["ip"]),
        "user_agent": s(&v["user_agent"]),
    }))
}

impl Addon for InternalPage {
    fn request_headers(&self, flow: &mut Flow) {
        let url = &flow.request.url;
        let ours = matches!(flow.request.method.as_str(), "GET" | "HEAD")
            && url.scheme_str() == Some("http")
            && matches!(url.port_u16(), None | Some(80))
            && url
                .host()
                .is_some_and(|h| HOSTS.iter().any(|ours| h.eq_ignore_ascii_case(ours)));
        if !ours {
            return;
        }
        let path = url.path().to_owned();
        let query = url.query().map(str::to_owned);
        let resp = self.route(flow, &path, query.as_deref());
        flow.response = Some(resp);
    }

    fn response(&self, flow: &mut Flow) {
        let url = &flow.request.url;
        if !url
            .host()
            .is_some_and(|h| h.eq_ignore_ascii_case(ECHO_HOST))
            || url.path() != ECHO_PATH
        {
            return;
        }
        let Some(id) = query_param(url.query(), "kage_probe").filter(|id| valid_id(id)) else {
            return;
        };
        let Some(resp) = &flow.response else { return };
        let raw = resp.body.as_deref().unwrap_or_default();
        let body = crate::encoding::decode_body(&resp.header, raw, ECHO_MAX)
            .map_or(Cow::Borrowed(raw), Cow::Owned);
        let client = flow_fingerprint(flow)
            .map(|fp| json!({"ja4": fp.ja4, "akamai": fp.akamai, "http": flow.request.proto}));
        let probe = json!({
            "id": id,
            "status": resp.status_code,
            "client": client,
            "server": echo_summary(&body),
        });
        let mut probes = self
            .probes
            .lock()
            .expect("probe pushes and reads cannot panic");
        probes.push_front((id.to_owned(), probe));
        probes.truncate(PROBES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_summary_reads_the_peet_fields() {
        let body = br#"{"ip":"1.2.3.4:5","http_version":"h2","user_agent":"UA","tls":{"ja4":"t13d1516h2_a_b"},"http2":{"akamai_fingerprint":"1:65536|0|0|m,a,s,p"}}"#;
        assert_eq!(
            echo_summary(body),
            Some(json!({
                "ja4": "t13d1516h2_a_b",
                "akamai": "1:65536|0|0|m,a,s,p",
                "http": "h2",
                "ip": "1.2.3.4:5",
                "user_agent": "UA",
            }))
        );
        assert_eq!(echo_summary(b"<html>not json</html>"), None);
    }

    #[test]
    fn probe_ids_and_query() {
        assert_eq!(
            query_param(Some("a=1&kage_probe=ab12"), "kage_probe"),
            Some("ab12")
        );
        assert_eq!(query_param(Some("kage_probe"), "kage_probe"), None);
        assert!(valid_id("0123456789abcdef"));
        assert!(!valid_id(""));
        assert!(!valid_id("a-b"));
        assert!(!valid_id(&"a".repeat(33)));
    }
}

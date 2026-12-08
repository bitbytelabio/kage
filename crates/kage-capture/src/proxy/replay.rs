//! Operator HTTP replay through the local MITM proxy, with the single-use
//! `X-Kage-Replay-Nonce` registry that lets a replay bypass the rewrite rules.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use http::Uri;
use kage_http::canonical_key;
use kage_mitm::{uri_host_port, uri_hostname};
use reqwest::header::{HOST, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Certificate, Method, Proxy, Url};
use serde::{Deserialize, Serialize};

use crate::error::{InvalidReplay, ReplayError, ReplayFailure};
use crate::store::{Traffic, host_only, valid_header_name};

pub const MAX_REPLAY_BODY: usize = 8 * 1024 * 1024;
pub const MAX_REPLAY_RESPONSE: usize = 2 * 1024 * 1024;
pub const MAX_REPLAY_HEADERS: usize = 200;
pub const REPLAY_NONCE_HEADER: &str = "X-Kage-Replay-Nonce";

/// Connect timeout of the replay client (to the local proxy).
const REPLAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

static REPLAY_NONCES: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub(crate) fn register_replay_nonce() -> Result<String, ReplayError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|source| ReplayError::Nonce { source })?;
    let nonce = hex::encode(raw);
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(nonce.clone());
    Ok(nonce)
}

pub(crate) fn delete_replay_nonce(nonce: &str) {
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(nonce);
}

pub(crate) fn consume_replay_nonce(nonce: &str) -> bool {
    if nonce.is_empty() {
        return false;
    }
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(nonce)
}

#[allow(dead_code)]
pub(crate) fn replay_nonce_count() -> usize {
    REPLAY_NONCES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len()
}

struct NonceGuard(Option<String>);

impl Drop for NonceGuard {
    fn drop(&mut self) {
        if let Some(n) = self.0.take() {
            delete_replay_nonce(&n);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<ReplayHeader>,
    pub body: Vec<u8>,
    pub apply_rules: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayResult {
    pub status: i32,
    pub headers: Vec<ReplayHeader>,
    pub raw: String,
    pub duration_ms: i64,
    pub truncated: bool,
    pub recorded: bool,
    /// Response body bytes as read (capped like `raw`); not serialized.
    #[serde(skip)]
    pub body: Vec<u8>,
}

fn is_replay_dropped(canonical: &str) -> bool {
    matches!(
        canonical,
        "Content-Length"
            | "Transfer-Encoding"
            | "Connection"
            | "Proxy-Connection"
            | "Proxy-Authorization"
            | "Keep-Alive"
            | "Te"
            | "Trailer"
            | "Expect"
    ) || canonical.eq_ignore_ascii_case(REPLAY_NONCE_HEADER)
}

/// Runs `fut` until `deadline`; `None` when the deadline passed first.
async fn until<F: Future>(deadline: Option<tokio::time::Instant>, fut: F) -> Option<F::Output> {
    match deadline {
        Some(d) => tokio::time::timeout_at(d, fut).await.ok(),
        None => Some(fut.await),
    }
}

impl Traffic {
    pub(crate) fn replay_recorded(&self, scheme: &str, host: &str) -> bool {
        if scheme != "https" {
            return true;
        }
        !self.tunneling(&host_only(host))
    }

    /// Sends an edited HTTP request through the local recording proxy and returns the response.
    ///
    /// Header names are sent title-cased; values keep their order and duplicates. Hop-by-hop
    /// headers (and those named in `Connection`) are dropped, a `Host` header must match the URL
    /// host, and redirects are returned rather than followed. Past `deadline` the replay fails
    /// with a "context deadline exceeded" error.
    pub async fn replay(
        &self,
        req: ReplayRequest,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ReplayResult, ReplayError> {
        let method = req.method.trim();
        if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
            return Err(InvalidReplay::MissingMethod.into());
        }
        let invalid_method = || InvalidReplay::InvalidMethod {
            method: method.to_owned(),
        };
        if !valid_header_name(method) {
            return Err(invalid_method().into());
        }
        // The target as written: its authority is what a `Host` header must match.
        let target: Uri = req
            .url
            .trim()
            .parse()
            .map_err(|source| InvalidReplay::InvalidUri { source })?;
        let scheme = target.scheme_str().unwrap_or("");
        if scheme != "http" && scheme != "https" {
            return Err(InvalidReplay::NotHttp.into());
        }
        let target_host = uri_host_port(&target).to_owned();
        if target_host.is_empty() || uri_hostname(&target).is_empty() {
            return Err(InvalidReplay::NoHost.into());
        }
        if target.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err(InvalidReplay::UserInfo.into());
        }
        if req.body.len() > MAX_REPLAY_BODY {
            return Err(ReplayError::BodyTooLarge {
                len: req.body.len(),
            });
        }
        if req.headers.len() > MAX_REPLAY_HEADERS {
            return Err(InvalidReplay::TooManyHeaders {
                count: req.headers.len(),
            }
            .into());
        }

        let mut connection_named: HashSet<String> = HashSet::new();
        for h in &req.headers {
            if canonical_key(h.name.trim()) != "Connection" {
                continue;
            }
            for token in h.value.split(',') {
                let tok = token.trim();
                if !tok.is_empty() {
                    connection_named.insert(canonical_key(tok));
                }
            }
        }

        let mut header = HeaderMap::new();
        let mut host = String::new();
        for h in &req.headers {
            let name = h.name.trim();
            let invalid_name = || InvalidReplay::InvalidHeaderName {
                name: h.name.clone(),
            };
            if !valid_header_name(name) {
                return Err(invalid_name().into());
            }
            if h.value.contains(['\r', '\n', '\0']) {
                return Err(InvalidReplay::HeaderLineBreak {
                    name: name.to_owned(),
                }
                .into());
            }
            let canonical = canonical_key(name);
            if canonical == "Upgrade" {
                return Err(InvalidReplay::Upgrade.into());
            }
            if canonical == "Host" {
                h.value.trim().clone_into(&mut host);
                if !host.eq_ignore_ascii_case(&target_host) {
                    return Err(InvalidReplay::HostMismatch { host, target_host }.into());
                }
                continue;
            }
            if is_replay_dropped(&canonical) || connection_named.contains(&canonical) {
                continue;
            }
            let name = HeaderName::from_bytes(canonical.as_bytes()).map_err(|_| invalid_name())?;
            let Ok(value) = HeaderValue::from_bytes(h.value.as_bytes()) else {
                return Err(InvalidReplay::InvalidHeaderValue { name: canonical }.into());
            };
            header.append(name, value);
        }
        if !host.is_empty() {
            let Ok(value) = HeaderValue::from_str(&host) else {
                return Err(InvalidReplay::InvalidHost { host }.into());
            };
            header.insert(HOST, value);
        }

        // reqwest sends a parsed URL, so the path is normalized as the WHATWG URL rules say.
        let url =
            Url::parse(&target.to_string()).map_err(|source| InvalidReplay::ParseUrl { source })?;
        let client = self.replay_client()?;
        let http_method = Method::from_bytes(method.as_bytes()).map_err(|_| invalid_method())?;

        let mut _nonce_guard = NonceGuard(None);
        if !req.apply_rules && self.replay_recorded(scheme, &target_host) {
            let nonce = register_replay_nonce()?;
            let value = HeaderValue::from_str(&nonce)
                .map_err(|source| ReplayError::NonceHeader { source })?;
            // REPLAY_NONCE_HEADER, lowercased as `HeaderName` requires.
            header.insert(HeaderName::from_static("x-kage-replay-nonce"), value);
            _nonce_guard = NonceGuard(Some(nonce));
        }

        let mut http_req = client.request(http_method, url).headers(header);
        if !req.body.is_empty() {
            http_req = http_req.body(req.body);
        }

        let fail = |source| ReplayError::Failed {
            method: method.to_owned(),
            target: target.to_string(),
            source,
        };
        let start = Instant::now();
        let mut resp = until(deadline, http_req.send())
            .await
            .ok_or_else(|| fail(ReplayFailure::Timeout))?
            .map_err(|e| fail(ReplayFailure::Send(e.without_url())))?;

        let read = until(deadline, async {
            let mut data = Vec::new();
            while let Some(chunk) = resp.chunk().await? {
                let remain = (MAX_REPLAY_RESPONSE + 1).saturating_sub(data.len());
                data.extend_from_slice(&chunk[..chunk.len().min(remain)]);
                if data.len() > MAX_REPLAY_RESPONSE {
                    break;
                }
            }
            Ok::<_, reqwest::Error>(data)
        })
        .await
        .ok_or_else(|| fail(ReplayFailure::ReadTimeout))?;
        let mut data = read.map_err(|e| fail(ReplayFailure::Read(e.without_url())))?;

        // Canonical names in sorted order, each with its values in arrival order.
        let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in resp.headers() {
            by_name
                .entry(canonical_key(k.as_str()))
                .or_default()
                .push(String::from_utf8_lossy(v.as_bytes()).into_owned());
        }
        let mut headers = Vec::new();
        let mut hdr_lines = String::new();
        for (k, vs) in by_name {
            for v in vs {
                let _ = writeln!(hdr_lines, "{k}: {v}");
                headers.push(ReplayHeader {
                    name: k.clone(),
                    value: v,
                });
            }
        }

        let mut truncated = false;
        if data.len() > MAX_REPLAY_RESPONSE {
            data.truncate(MAX_REPLAY_RESPONSE);
            truncated = true;
        }
        let duration_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        let status = resp.status();
        let raw = format!(
            "{:?} {} {}\n{}\n{}",
            resp.version(),
            status.as_str(),
            status.canonical_reason().unwrap_or_default(),
            hdr_lines,
            String::from_utf8_lossy(&data)
        );
        Ok(ReplayResult {
            status: i32::from(status.as_u16()),
            headers,
            raw,
            duration_ms,
            truncated,
            recorded: self.replay_recorded(scheme, &target_host),
            body: data,
        })
    }

    /// The replay client: every request through the local proxy (a `0.0.0.0` listen address
    /// is dialed on loopback), trusting the proxy CA besides the platform roots, without
    /// transparent decompression, returning redirects instead of following them.
    fn replay_client(&self) -> Result<reqwest::Client, ReplayError> {
        let mut proxy_url = Url::parse(&self.proxy_addr())
            .map_err(|source| ReplayError::ProxyAddress { source })?;
        if proxy_url.host_str() == Some("0.0.0.0") {
            proxy_url
                .set_host(Some("127.0.0.1"))
                .map_err(|source| ReplayError::ProxyAddress { source })?;
        }
        let ca_path = self.ca_cert_path();
        let pem_bytes = fs::read(&ca_path).map_err(|source| ReplayError::ReadProxyCa { source })?;
        let certs = match pem::parse_many(&pem_bytes) {
            Ok(parsed) => parsed
                .iter()
                .filter(|b| b.tag() == "CERTIFICATE")
                .map(|b| Certificate::from_der(b.contents()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ReplayError::ProxyCaCert {
                    source: e.without_url(),
                })?,
            Err(_) => Vec::new(),
        };
        if certs.is_empty() {
            return Err(ReplayError::NoProxyCaCert { path: ca_path });
        }
        let proxy = Proxy::all(proxy_url).map_err(|e| ReplayError::ProxyConfig {
            source: e.without_url(),
        })?;
        reqwest::Client::builder()
            .proxy(proxy)
            .tls_certs_merge(certs)
            .no_gzip()
            .redirect(Policy::none())
            .connect_timeout(REPLAY_CONNECT_TIMEOUT)
            .http1_title_case_headers()
            .build()
            .map_err(|e| ReplayError::BuildClient {
                source: e.without_url(),
            })
    }
}

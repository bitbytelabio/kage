//! In-process Interactsh-compatible server for tests (`mock` feature).
//!
//! It implements `/register`, `/poll`, `/deregister`, `/upload`, hosted files, reflection,
//! dynamic responses, shared and wildcard buckets with the real payload encryption. It counts
//! every HTTP request it receives (so callers can assert that a policy check made no
//! connection) and lets tests inject interactions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rsa::PublicKey;
use rsa::pkcs8::DecodePublicKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::id::{self, IdLengths};
use crate::{Capabilities, crypto};

const TIMESTAMP: &str = "2026-01-02T03:04:05.123456789Z";

/// Options of a mock server. Defaults match a v1.4 server with default lengths, no uploads,
/// no dynamic responses and no wildcard.
#[derive(Debug, Clone)]
pub struct MockConfig {
    pub token: Option<String>,
    pub lengths: IdLengths,
    /// `None` simulates a server older than v1.4 (no capabilities in the registration answer).
    pub capabilities: Option<Capabilities>,
    pub dynamic_response: bool,
    pub wildcard: bool,
    /// Domains the server knows; empty means any host is below a served domain for wildcard.
    pub domains: Vec<String>,
    pub upload: bool,
    pub upload_max_file_size: u64,
    pub upload_max_files: u32,
    pub upload_max_total_size: u64,
    pub ftp: bool,
    /// Answered for every default-handler request (`-default-http-response`).
    pub default_http_response: Option<String>,
    /// Answers `POST /upload` like a server older than 1.4 (200 HTML from the catch-all).
    pub legacy_upload_page: bool,
    /// Answers the next N registrations with 400 already exists (to test id collisions).
    pub register_conflicts: usize,
    /// Answers the next N polls with 500 (to test listeners surviving a failed poll).
    pub poll_failures: usize,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            token: None,
            lengths: IdLengths::default(),
            capabilities: Some(Capabilities::default()),
            dynamic_response: false,
            wildcard: false,
            domains: Vec::new(),
            upload: false,
            upload_max_file_size: 1 << 20,
            upload_max_files: 5,
            upload_max_total_size: 1 << 30,
            ftp: false,
            default_http_response: None,
            legacy_upload_page: false,
            register_conflicts: 0,
            poll_failures: 0,
        }
    }
}

#[derive(Default)]
struct State {
    cfg: MockConfig,
    requests: usize,
    sessions: HashMap<String, Registered>,
    deregistered: Vec<String>,
    shared: Vec<(u64, String)>,
    wildcard: Vec<(u64, String)>,
    next_seq: u64,
    upload_bytes: u64,
    remaining_conflicts: usize,
    remaining_poll_failures: usize,
}

struct Registered {
    secret: String,
    public: PublicKey,
    pending: Vec<Vec<u8>>,
    uploads: Vec<Uploaded>,
    shared_cursor: u64,
    wildcard_cursor: u64,
}

struct Uploaded {
    name: String,
    data: Vec<u8>,
    size: u64,
}

/// A running mock server; stops when dropped.
pub struct MockServer {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockServer {
    /// Binds `127.0.0.1:0`; with `token` set every API request must send it as `Authorization`.
    pub async fn start(token: Option<&str>) -> std::io::Result<Self> {
        Self::start_with(MockConfig {
            token: token.map(str::to_owned),
            ..MockConfig::default()
        })
        .await
    }

    /// Binds `127.0.0.1:0` with explicit server behavior.
    pub async fn start_with(config: MockConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let conflicts = config.register_conflicts;
        let poll_failures = config.poll_failures;
        let state = Arc::new(Mutex::new(State {
            cfg: config,
            remaining_conflicts: conflicts,
            remaining_poll_failures: poll_failures,
            ..State::default()
        }));
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&shared);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| handle(Arc::clone(&st), req));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Ok(Self { addr, state, task })
    }

    /// `http://127.0.0.1:<port>`, usable as [`crate::Config::server`].
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// HTTP requests received so far, including rejected ones.
    pub fn request_count(&self) -> usize {
        self.lock().requests
    }

    /// Correlation ids currently registered.
    pub fn registered(&self) -> Vec<String> {
        self.lock().sessions.keys().cloned().collect()
    }

    /// Correlation ids that deregistered, in order.
    pub fn deregistered(&self) -> Vec<String> {
        self.lock().deregistered.clone()
    }

    /// Drops a registration without deregistering, as a server restart would.
    pub fn forget(&self, correlation_id: &str) -> bool {
        self.lock().sessions.remove(correlation_id).is_some()
    }

    /// Queues an interaction for the session owning `unique_id`'s correlation id.
    /// Returns false when no such session is registered.
    pub fn push_interaction(&self, unique_id: &str, protocol: &str, raw_request: &str) -> bool {
        let lengths = self.lock().cfg.lengths;
        let Some(cid) = unique_id.get(..lengths.correlation) else {
            return false;
        };
        let mut st = self.lock();
        let Some(reg) = st.sessions.get_mut(cid) else {
            return false;
        };
        reg.pending.push(
            serde_json::to_vec(&json!({
                "protocol": protocol,
                "unique-id": unique_id,
                "full-id": unique_id,
                "q-type": if protocol == "dns" { "A" } else { "" },
                "raw-request": raw_request,
                "raw-response": "HTTP/1.1 200 OK\r\n\r\n",
                "remote-address": "203.0.113.7",
                "timestamp": TIMESTAMP,
            }))
            .expect("a JSON value always encodes"),
        );
        true
    }

    /// Queues an arbitrary plaintext entry (for malformed-entry tests).
    pub fn push_raw_entry(&self, correlation_id: &str, plain: &[u8]) -> bool {
        let mut st = self.lock();
        let Some(reg) = st.sessions.get_mut(correlation_id) else {
            return false;
        };
        reg.pending.push(plain.to_vec());
        true
    }

    /// Adds a shared (`extra`) entry, delivered to every current and future session.
    pub fn push_shared_entry(&self, plain: &[u8]) -> bool {
        let mut st = self.lock();
        let seq = next_seq(&mut st);
        st.shared
            .push((seq, String::from_utf8_lossy(plain).into_owned()));
        true
    }

    /// Adds a wildcard (`tlddata`) entry, delivered to every current and future session.
    pub fn push_wildcard_entry(&self, plain: &[u8]) -> bool {
        let mut st = self.lock();
        let seq = next_seq(&mut st);
        st.wildcard
            .push((seq, String::from_utf8_lossy(plain).into_owned()));
        true
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .expect("mock state lock is never held across a panic")
    }
}

fn next_seq(st: &mut State) -> u64 {
    st.next_seq += 1;
    st.next_seq
}

async fn handle(
    state: Arc<Mutex<State>>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, !> {
    let (parts, body) = req.into_parts();
    let body = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let (resp, delay) = {
        let mut st = state
            .lock()
            .expect("mock state lock is never held across a panic");
        st.requests += 1;
        route(&mut st, &parts, &body)
    };
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    Ok(resp)
}

fn route(
    st: &mut State,
    parts: &hyper::http::request::Parts,
    body: &[u8],
) -> (Response<Full<Bytes>>, Option<Duration>) {
    let path = parts.uri.path();
    let method = parts.method.clone();
    let unauthorized = || {
        let mut resp = Response::new(Full::new(Bytes::new()));
        *resp.status_mut() = StatusCode::UNAUTHORIZED;
        resp
    };
    if path == "/upload" && st.cfg.legacy_upload_page {
        return default_route(st, parts, body);
    }
    let api = matches!(path, "/register" | "/deregister" | "/poll" | "/upload");
    if api
        && let Some(expected) = st.cfg.token.as_deref()
    {
        let sent = parts.headers.get(AUTHORIZATION).map(|v| v.as_bytes());
        if sent != Some(expected.as_bytes()) {
            return (unauthorized(), None);
        }
    }
    let (resp, delay) = match (method, path) {
        (Method::POST, "/register") => (register(st, body), None),
        (Method::POST, "/deregister") => (deregister(st, body), None),
        (Method::GET, "/poll") => {
            if st.remaining_poll_failures > 0 {
                st.remaining_poll_failures -= 1;
                (
                    json_error(StatusCode::INTERNAL_SERVER_ERROR, "injected poll failure"),
                    None,
                )
            } else {
                (poll(st, parts.uri.query().unwrap_or("")), None)
            }
        }
        (Method::POST, "/upload") => (upload(st, body), None),
        (_, p) if p.starts_with("/f/") => (serve_uploaded(st, parts, p), None),
        _ => default_route(st, parts, body),
    };
    (resp, delay)
}

fn default_route(
    st: &mut State,
    parts: &hyper::http::request::Parts,
    _body: &[u8],
) -> (Response<Full<Bytes>>, Option<Duration>) {
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().unwrap_or("");
    let host = request_host(parts);
    let reflection = if path.to_ascii_lowercase().starts_with("/s/") {
        String::new()
    } else {
        reflection(&host, st.cfg.lengths)
    };
    let mut status = StatusCode::OK;
    let mut headers: Vec<(String, String)> = Vec::new();
    let body: Vec<u8>;
    let mut content_type = "text/html; charset=utf-8";
    let mut delay = None;

    if let Some(response) = &st.cfg.default_http_response {
        body = response.clone().into_bytes();
    } else if path.to_ascii_lowercase().starts_with("/s/") {
        status = StatusCode::NOT_FOUND;
        body = b"404 page not found\n".to_vec();
        content_type = "text/plain; charset=utf-8";
    } else if path == "/" && reflection.is_empty() {
        body = format!("<html><head></head><body>Interactsh Server ({host})</body></html>")
            .into_bytes();
    } else if path.eq_ignore_ascii_case("/robots.txt") {
        body = format!("User-agent: *\nDisallow: / # {reflection}").into_bytes();
        content_type = "text/plain; charset=utf-8";
    } else if path.to_ascii_lowercase().ends_with(".json") {
        body = json!({"data": reflection}).to_string().into_bytes();
        content_type = "application/json";
    } else if path.to_ascii_lowercase().ends_with(".xml") {
        body = format!("<data>{reflection}</data>").into_bytes();
        content_type = "application/xml";
    } else if st.cfg.dynamic_response
        && (!query.is_empty() || path.to_ascii_lowercase().starts_with("/b64_body:"))
    {
        let dynamic = dynamic_response(&path, query);
        status = dynamic.status;
        headers = dynamic.headers;
        body = dynamic.body;
        delay = dynamic.delay;
        content_type = "text/plain; charset=utf-8";
    } else {
        body = format!("<html><head></head><body>{reflection}</body></html>").into_bytes();
    }

    let req_dump = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        parts.method,
        parts
            .uri
            .path_and_query()
            .map_or("/".to_owned(), |p| p.as_str().to_owned()),
        host
    );
    let resp_dump = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\n\r\n{}\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or(""),
        body.len(),
        String::from_utf8_lossy(&body)
            .chars()
            .take(512)
            .collect::<String>()
    );
    record_http_hit(st, &host, &req_dump, &resp_dump);

    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    if let Ok(value) = hyper::header::HeaderValue::from_str(content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, value);
    }
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (
            hyper::header::HeaderName::from_bytes(name.trim().as_bytes()),
            hyper::header::HeaderValue::from_str(&value),
        ) {
            resp.headers_mut().append(name, value);
        }
    }
    (resp, delay)
}

struct Dynamic {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Option<Duration>,
}

fn dynamic_response(path: &str, query: &str) -> Dynamic {
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut status = StatusCode::OK;
    let mut headers = Vec::new();
    let mut body = Vec::new();
    let mut delay = None;

    const PREFIX: &str = "/b64_body:";
    if path.to_ascii_lowercase().starts_with(PREFIX) {
        let encoded = &path[PREFIX.len()..];
        let decoded = STANDARD
            .decode(encoded)
            .or_else(|_| STANDARD.decode(encoded.trim_end_matches('/')))
            .ok();
        if let Some(decoded) = decoded {
            body.extend_from_slice(&decoded);
        }
    }
    for (key, value) in &pairs {
        if key == "header"
            && let Some((name, value)) = value.split_once(':')
        {
            headers.push((name.to_owned(), value.to_owned()));
        }
    }
    if let Some((_, value)) = pairs.iter().find(|(k, _)| k == "delay")
        && let Ok(secs) = value.parse::<u64>()
    {
        delay = Some(Duration::from_secs(secs));
    }
    if let Some((_, value)) = pairs.iter().find(|(k, _)| k == "status")
        && let Ok(code) = value.parse::<u16>()
        && let Ok(code) = StatusCode::from_u16(code)
    {
        status = code;
    }
    for (key, value) in &pairs {
        if key == "body" {
            body.extend_from_slice(value.as_bytes());
        }
    }
    for (key, value) in &pairs {
        if key == "b64_body"
            && let Ok(decoded) = STANDARD.decode(value)
        {
            body.extend_from_slice(&decoded);
        }
    }
    Dynamic {
        status,
        headers,
        body,
        delay,
    }
}

fn request_host(parts: &hyper::http::request::Parts) -> String {
    parts
        .headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| parts.uri.authority().map(|a| a.to_string()))
        .unwrap_or_default()
}

fn reflection(host: &str, lengths: IdLengths) -> String {
    let total = lengths.total();
    let mut random = "";
    for part in host.split('.') {
        let bytes = part.as_bytes();
        if bytes.len() < total {
            continue;
        }
        for i in 0..=bytes.len() - total {
            let Some(window) = part.get(i..i + total) else {
                continue;
            };
            if id::is_id_ci(window, lengths) {
                random = part;
            }
        }
    }
    random.chars().rev().collect()
}

/// Finds the first id of `lengths` in a host, with the `full-id` the server records.
fn host_id(host: &str, lengths: IdLengths) -> Option<(String, String)> {
    let parts: Vec<&str> = host.split('.').collect();
    let total = lengths.total();
    for (i, part) in parts.iter().enumerate() {
        let bytes = part.as_bytes();
        if bytes.len() < total {
            continue;
        }
        for start in 0..=bytes.len() - total {
            let Some(window) = part.get(start..start + total) else {
                continue;
            };
            if id::is_id_ci(window, lengths) {
                return Some((window.to_ascii_lowercase(), parts[..=i].join(".")));
            }
        }
    }
    None
}

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once("]:") {
            return inside;
        }
        return host;
    }
    if host.matches(':').count() == 1
        && let Some((name, port)) = host.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return name;
    }
    host
}

fn record_http_hit(st: &mut State, host: &str, req_dump: &str, resp_dump: &str) {
    let lengths = st.cfg.lengths;
    if let Some((unique, full)) = host_id(host, lengths) {
        let cid = &unique[..lengths.correlation];
        if let Some(reg) = st.sessions.get_mut(cid) {
            reg.pending.push(
                serde_json::to_vec(&json!({
                    "protocol": "http",
                    "unique-id": unique,
                    "full-id": full,
                    "q-type": "",
                    "raw-request": req_dump,
                    "raw-response": resp_dump,
                    "remote-address": "127.0.0.1",
                    "timestamp": TIMESTAMP,
                }))
                .expect("a JSON value always encodes"),
            );
        }
    }
    if st.cfg.wildcard {
        let host_only = strip_port(host);
        let matches_domain = st.cfg.domains.is_empty()
            || st.cfg.domains.iter().any(|domain| {
                let domain = domain.trim_end_matches('.');
                host_only.eq_ignore_ascii_case(domain)
                    || host_only
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{}", domain.to_ascii_lowercase()))
            });
        if matches_domain {
            let seq = next_seq(st);
            let entry = json!({
                "protocol": "http",
                "unique-id": host,
                "full-id": host,
                "q-type": "",
                "raw-request": req_dump,
                "raw-response": resp_dump,
                "remote-address": "127.0.0.1",
                "timestamp": TIMESTAMP,
            });
            st.wildcard.push((seq, entry.to_string()));
        }
    }
}

fn register(st: &mut State, body: &[u8]) -> Response<Full<Bytes>> {
    if st.remaining_conflicts > 0 {
        st.remaining_conflicts -= 1;
        return bad("could not set id and public key: correlation-id provided already exists");
    }
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return bad("invalid json");
    };
    let (Some(pk), Some(secret), Some(cid)) = (
        v["public-key"].as_str(),
        v["secret-key"].as_str(),
        v["correlation-id"].as_str(),
    ) else {
        return bad("missing fields");
    };
    let Some(public) = STANDARD
        .decode(pk)
        .ok()
        .and_then(|pem| String::from_utf8(pem).ok())
        .and_then(|pem| PublicKey::from_public_key_pem(&pem).ok())
    else {
        return bad("invalid public key");
    };
    if st.sessions.contains_key(cid) {
        return bad("could not set id and public key: correlation-id provided already exists");
    }
    st.sessions.insert(
        cid.to_owned(),
        Registered {
            secret: secret.to_owned(),
            public,
            pending: Vec::new(),
            uploads: Vec::new(),
            shared_cursor: 0,
            wildcard_cursor: 0,
        },
    );
    let mut answer = json!({"message": "registration successful"});
    if let Some(caps) = st.cfg.capabilities {
        answer["capabilities"] = serde_json::to_value(caps).expect("capabilities encode");
    }
    reply(StatusCode::OK, answer)
}

fn deregister(st: &mut State, body: &[u8]) -> Response<Full<Bytes>> {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return bad("invalid json");
    };
    let (Some(cid), Some(secret)) = (v["correlation-id"].as_str(), v["secret-key"].as_str()) else {
        return bad("missing fields");
    };
    if st.sessions.get(cid).is_none_or(|r| r.secret != secret) {
        return bad("could not deregister");
    }
    if let Some(reg) = st.sessions.remove(cid) {
        let bytes: u64 = reg.uploads.iter().map(|u| u.size).sum();
        st.upload_bytes = st.upload_bytes.saturating_sub(bytes);
    }
    st.deregistered.push(cid.to_owned());
    reply(
        StatusCode::OK,
        json!({"message": "deregistration successful"}),
    )
}

fn poll(st: &mut State, query: &str) -> Response<Full<Bytes>> {
    let mut id = "";
    let mut secret = "";
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("id", v)) => id = v,
            Some(("secret", v)) => secret = v,
            _ => {}
        }
    }
    let Some((stored_secret, shared_cursor, wildcard_cursor)) = st
        .sessions
        .get(id)
        .map(|r| (r.secret.clone(), r.shared_cursor, r.wildcard_cursor))
    else {
        return bad(
            "could not get interactions: cause=\"could not get correlation-id from cache\"",
        );
    };
    if stored_secret != secret {
        return bad("could not get interactions: invalid secret key passed for user");
    }
    let extra: Vec<String> = st
        .shared
        .iter()
        .filter(|(seq, _)| *seq > shared_cursor)
        .map(|(_, entry)| entry.clone())
        .collect();
    let tld: Vec<String> = if st.cfg.wildcard {
        st.wildcard
            .iter()
            .filter(|(seq, _)| *seq > wildcard_cursor)
            .map(|(_, entry)| entry.clone())
            .collect()
    } else {
        Vec::new()
    };
    let shared_max = st.shared.last().map(|(seq, _)| *seq).unwrap_or(0);
    let wildcard_max = st.wildcard.last().map(|(seq, _)| *seq).unwrap_or(0);
    let Some(reg) = st.sessions.get_mut(id) else {
        return bad("could not get interactions");
    };
    reg.shared_cursor = shared_max;
    reg.wildcard_cursor = wildcard_max;

    let mut aes_key = [0u8; 32];
    if getrandom::fill(&mut aes_key).is_err() {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": "rng"}));
    }
    let mut data = Vec::new();
    for item in reg.pending.drain(..) {
        match crypto::encrypt_entry(&aes_key, &item, crypto::Mode::Ctr) {
            Ok(entry) => data.push(entry),
            Err(_) => return reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": "aes"})),
        }
    }
    let Ok(wrapped) = crypto::encrypt_aes_key(&reg.public, &aes_key) else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": "rsa"}));
    };
    reply(
        StatusCode::OK,
        json!({
            "data": data,
            "extra": if extra.is_empty() { Value::Null } else { json!(extra) },
            "aes_key": wrapped,
            "tlddata": if tld.is_empty() { Value::Null } else { json!(tld) },
        }),
    )
}

fn serve_uploaded(
    st: &mut State,
    parts: &hyper::http::request::Parts,
    path: &str,
) -> Response<Full<Bytes>> {
    let host = request_host(parts);
    let host_only = strip_port(&host);
    let lengths = st.cfg.lengths;
    let found = host_id(host_only, lengths);
    let name = path.strip_prefix("/f/").unwrap_or_default();
    let mut status = StatusCode::NOT_FOUND;
    let mut body = b"404 page not found\n".to_vec();
    let mut summary = String::new();

    if let Some((unique, full)) = &found {
        let cid = &unique[..lengths.correlation];
        let meta = st
            .sessions
            .get(cid)
            .and_then(|reg| reg.uploads.iter().find(|u| u.name == name));
        if let Some(file) = meta {
            status = StatusCode::OK;
            body = file.data.clone();
            summary = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n[body elided: {} bytes]\n",
                file.size, file.size
            );
        }
        if summary.is_empty() {
            summary = format!(
                "HTTP/1.1 404 Not Found\r\n\r\n[no hosted file for {name:?} on this session]\n"
            );
        }
        let req_dump = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n\r\n",
            parts.method,
            parts
                .uri
                .path_and_query()
                .map_or("/".to_owned(), |p| p.as_str().to_owned()),
            host
        );
        if let Some(reg) = st.sessions.get_mut(cid) {
            reg.pending.push(
                serde_json::to_vec(&json!({
                    "protocol": "http",
                    "unique-id": unique,
                    "full-id": full,
                    "q-type": "",
                    "raw-request": req_dump,
                    "raw-response": summary,
                    "remote-address": "127.0.0.1",
                    "timestamp": TIMESTAMP,
                }))
                .expect("a JSON value always encodes"),
            );
        }
    }
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    if status.is_success() {
        resp.headers_mut().insert(
            CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/octet-stream"),
        );
    }
    resp
}

fn upload(st: &mut State, body: &[u8]) -> Response<Full<Bytes>> {
    if !st.cfg.upload {
        return json_error(
            StatusCode::NOT_IMPLEMENTED,
            "file upload is not enabled on this server",
        );
    }
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return bad("invalid json");
    };
    let (Some(cid), Some(secret)) = (v["correlation-id"].as_str(), v["secret-key"].as_str()) else {
        return bad("missing fields");
    };
    let Some(files) = v["files"].as_array() else {
        return bad("no files provided");
    };
    if files.is_empty() {
        return bad("no files provided");
    }
    if files.len() > st.cfg.upload_max_files as usize {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!("too many files, limit is {}", st.cfg.upload_max_files),
        );
    }
    let mut decoded = Vec::with_capacity(files.len());
    let mut names = Vec::with_capacity(files.len());
    for f in files {
        let Some(name) = f["name"].as_str() else {
            return bad("missing file name");
        };
        if !valid_name(name) {
            return bad(&format!("invalid file name {name:?}"));
        }
        if names.contains(&name) {
            return bad(&format!("duplicate file name {name:?}"));
        }
        names.push(name);
        let Some(data) = f["data"].as_str() else {
            return bad("missing file data");
        };
        let Ok(bytes) = STANDARD.decode(data) else {
            return bad(&format!("could not decode data for {name:?}"));
        };
        if bytes.is_empty() {
            return bad(&format!("file {name:?} is empty"));
        }
        if bytes.len() as u64 > st.cfg.upload_max_file_size {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!(
                    "file {name:?} exceeds the {} byte limit",
                    st.cfg.upload_max_file_size
                ),
            );
        }
        decoded.push(bytes);
    }
    let Some(reg) = st.sessions.get(cid) else {
        return json_error(StatusCode::NOT_FOUND, "unknown correlation-id");
    };
    if reg.secret != secret {
        return json_error(
            StatusCode::FORBIDDEN,
            "invalid secret key for correlation-id",
        );
    }
    if cid.len() != st.cfg.lengths.correlation || !id::is_xid(cid) {
        return bad("invalid correlation-id");
    }

    let mut new_names = 0usize;
    let mut deltas: Vec<i64> = Vec::with_capacity(names.len());
    let mut new_total = st.upload_bytes;
    let reg_ref = st.sessions.get(cid).expect("checked above");
    for (name, bytes) in names.iter().zip(&decoded) {
        let existing = reg_ref.uploads.iter().find(|u| u.name == *name);
        if existing.is_none()
            && reg_ref.uploads.len() + new_names >= st.cfg.upload_max_files as usize
        {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!(
                    "session already holds {} files, limit is {}",
                    reg_ref.uploads.len() + new_names,
                    st.cfg.upload_max_files
                ),
            );
        }
        if existing.is_none() {
            new_names += 1;
        }
        let old = existing.map_or(0, |u| u.size as i64);
        let delta = bytes.len() as i64 - old;
        deltas.push(delta);
        if delta > 0 {
            new_total += delta as u64;
        } else {
            new_total -= (-delta) as u64;
        }
    }
    if new_total > st.cfg.upload_max_total_size {
        return json_error(
            StatusCode::INSUFFICIENT_STORAGE,
            "server upload capacity exhausted",
        );
    }
    st.upload_bytes = new_total;

    let Some(reg) = st.sessions.get_mut(cid) else {
        return json_error(StatusCode::NOT_FOUND, "unknown correlation-id");
    };
    let mut response = Vec::new();
    for ((name, bytes), _) in names.iter().zip(&decoded).zip(&deltas) {
        let size = bytes.len() as u64;
        let sha = sha256_hex(bytes);
        let record = Uploaded {
            name: (**name).to_owned(),
            data: bytes.clone(),
            size,
        };
        if let Some(pos) = reg.uploads.iter().position(|u| u.name == *name) {
            reg.uploads[pos] = record;
        } else {
            reg.uploads.push(record);
        }
        response.push(json!({
            "name": name,
            "size": size,
            "sha256": sha,
            "http-path": format!("/f/{name}"),
            "ftp-path": format!("/.interactsh-user-uploads/{cid}/{name}"),
        }));
    }
    reply(
        StatusCode::OK,
        json!({"message": "upload successful", "files": response}),
    )
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn bad(msg: &str) -> Response<Full<Bytes>> {
    json_error(StatusCode::BAD_REQUEST, msg)
}

fn json_error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    reply(status, json!({"error": msg}))
}

fn reply(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    resp
}

//! In-process Interactsh-compatible server for tests (`mock` feature).
//!
//! It implements `/register`, `/poll` and `/deregister` with the real payload
//! encryption, counts every HTTP request it receives (so callers can assert that
//! a policy check made no connection) and lets tests inject interactions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rsa::PublicKey;
use rsa::pkcs8::DecodePublicKey;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::{CORRELATION_ID_LEN, crypto};

#[derive(Default)]
struct State {
    token: Option<String>,
    requests: usize,
    sessions: HashMap<String, Registered>,
    deregistered: Vec<String>,
}

struct Registered {
    secret: String,
    public: PublicKey,
    pending: Vec<Vec<u8>>,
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
    /// Binds `127.0.0.1:0`; with `token` set every request must send it as `Authorization`.
    pub async fn start(token: Option<&str>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(State {
            token: token.map(str::to_owned),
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
        let Some(cid) = unique_id.get(..CORRELATION_ID_LEN) else {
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
                "timestamp": "2026-01-02T03:04:05.123456789Z",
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

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .expect("mock state lock is never held across a panic")
    }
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
    let mut st = state
        .lock()
        .expect("mock state lock is never held across a panic");
    st.requests += 1;
    if let Some(token) = &st.token {
        let sent = parts.headers.get(hyper::header::AUTHORIZATION);
        if sent.is_none_or(|v| v.as_bytes() != token.as_bytes()) {
            return Ok(reply(
                StatusCode::UNAUTHORIZED,
                json!({"error": "unauthorized"}),
            ));
        }
    }
    let resp = match (parts.method, parts.uri.path()) {
        (Method::POST, "/register") => register(&mut st, &body),
        (Method::POST, "/deregister") => deregister(&mut st, &body),
        (Method::GET, "/poll") => poll(&mut st, parts.uri.query().unwrap_or("")),
        _ => reply(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    };
    Ok(resp)
}

fn register(st: &mut State, body: &[u8]) -> Response<Full<Bytes>> {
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
    st.sessions.insert(
        cid.to_owned(),
        Registered {
            secret: secret.to_owned(),
            public,
            pending: Vec::new(),
        },
    );
    reply(
        StatusCode::OK,
        json!({"message": "registration successful"}),
    )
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
    st.sessions.remove(cid);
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
    let Some(reg) = st.sessions.get_mut(id).filter(|r| r.secret == secret) else {
        return bad("could not get interactions");
    };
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
        json!({"data": data, "extra": null, "aes_key": wrapped, "tld_data": null}),
    )
}

fn bad(msg: &str) -> Response<Full<Bytes>> {
    reply(StatusCode::BAD_REQUEST, json!({"error": msg}))
}

fn reply(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    resp
}

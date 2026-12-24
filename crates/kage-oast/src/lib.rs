//! Pure-Rust client for the Interactsh v1 protocol, including everything a self-hosted
//! `projectdiscovery/interactsh-server` v1.4.1 offers: several domains, custom id lengths,
//! shared and wildcard interactions, dynamic HTTP answers, hosted files and endpoint checks.
//!
//! A [`Session`] registers an RSA-2048 public key under a correlation id, hands out probe
//! domains with [`Session::next_probe`] or [`Session::next_probe_on`], polls interactions with
//! [`Session::poll`], hosts files with [`Session::upload`] and deregisters with
//! [`Session::deregister`].
//!
//! [`detect_lengths`] measures a server's id lengths and [`check_server`] tests everything a
//! payload needs end to end.
//!
//! The client never picks a server on its own and never follows redirects: the caller decides
//! which endpoint is allowed before any I/O happens.

#![forbid(unsafe_code)]

mod check;
mod crypto;
mod id;
mod payload;
mod poll;
mod poll_body;
mod upload;

#[cfg(feature = "mock")]
pub mod mock;

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use jiff::Timestamp;
use reqwest::header::{AUTHORIZATION, DATE, HeaderMap, HeaderValue};
use reqwest::{Client, StatusCode};
use rsa::PrivateKey;
use serde::{Deserialize, Serialize};
use url::Url;

pub use check::{DomainCheck, Listener, ServerCheck, check_server, detect_lengths};
pub use id::{CORRELATION_ID_LEN, IdLengths, NONCE_LEN};
pub use payload::{Answer, HostedFile, Payloads, Probe, UploadFile};
pub use poll::keep_within;

use poll_body::{PollBody, PollResponse};

/// Errors of the Interactsh client.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server address is not a host or an `http(s)://` URL.
    #[error("invalid server: {0}")]
    InvalidServer(String),
    /// The proxy URL was rejected by the HTTP client.
    #[error("invalid proxy: {0}")]
    InvalidProxy(String),
    /// The server answered 401: the token is missing or wrong.
    #[error("unauthorized: the server rejected the token")]
    Unauthorized,
    /// The server still has the correlation id (somebody else's session, or a live restored session).
    #[error("already registered: the server still holds this correlation id")]
    AlreadyRegistered,
    /// The server's id lengths could not be measured, and why.
    #[error("lengths: {0}")]
    Lengths(String),
    /// A file upload was refused before or by the server, with the reason and the way on.
    #[error("upload: {0}")]
    Upload(String),
    /// The server takes no more files for this session (`-upload-max-files`), with its reason:
    /// another session can host the next one.
    #[error(
        "upload: {0}: send it as an HTTP answer instead, or start the server with a higher -upload-max-files"
    )]
    SessionFull(String),
    /// The end-to-end server check failed, with what to check.
    #[error("server check: {0}")]
    Check(String),
    /// Any other non-2xx answer, with the start of its body.
    #[error("server returned {status}: {body}")]
    Status { status: u16, body: String },
    /// Transport failure; the URL (which carries the poll secret) is removed. The message
    /// carries the source chain, so the cause (DNS, connect, TLS) is not reduced to reqwest's
    /// outermost "error sending request".
    #[error("http: {}", error_chain(.0))]
    Http(reqwest::Error),
    #[error("decode: {0}")]
    Decode(String),
    #[error("crypto: {0}")]
    Crypto(String),
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Self::Http(e.without_url())
    }
}

/// `e` and its sources on one line, skipping a source already contained in the text.
pub(crate) fn error_chain(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    use std::fmt::Write as _;
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        let text = s.to_string();
        if !msg.contains(&text) {
            let _ = write!(msg, ": {text}");
        }
        src = s.source();
    }
    msg
}

/// Largest response body read, in bytes. A poll has its own limits, per entry.
const MAX_RESPONSE_BYTES: usize = 1 << 20;

/// Most time one poll may take when bytes keep arriving.
const POLL_TIMEOUT: Duration = Duration::from_mins(10);

/// The interactions of one poll. Entries that could not be decrypted or parsed, or are too large,
/// are counted in `skipped` instead of failing the poll: the server has already dropped them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PollBatch {
    pub interactions: Vec<Interaction>,
    pub skipped: usize,
    /// Payload hits of other clients of this token, seen in the wildcard bucket and left out.
    pub foreign: usize,
    /// Shared and wildcard entries from before the registration, left out: a new session is
    /// first handed all that the server still holds of them.
    pub backlog: usize,
}

/// Connection settings of one Interactsh endpoint.
#[derive(Debug, Clone)]
pub struct Config {
    /// Host (`oast.example.com`, implies `https://`) or `http(s)://host[:port]` URL.
    pub server: String,
    /// More domains of the same server (`-domain a,b,c`) that payloads may use; the server's own host is always one.
    pub domains: Vec<String>,
    pub lengths: IdLengths,
    /// Sent verbatim as the `Authorization` header when set.
    pub token: Option<String>,
    /// Proxy for every request (`http://`, `https://`, `socks5://`). Without it the
    /// client connects directly and ignores the system proxy environment.
    pub proxy: Option<String>,
    /// Per-request timeout; for a poll it is how long the server may stay silent.
    pub timeout: Duration,
    /// Pinned addresses for host names (the server or proxy host): connections to such a
    /// host use only these addresses instead of the system resolver.
    pub resolve: Vec<ResolveOverride>,
}

/// Addresses a connection to `host` must use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveOverride {
    pub host: String,
    pub addrs: Vec<SocketAddr>,
}

impl Config {
    pub fn new(server: impl Into<String>) -> Self {
        Self {
            server: server.into(),
            domains: Vec::new(),
            lengths: IdLengths::default(),
            token: None,
            proxy: None,
            timeout: Duration::from_secs(15),
            resolve: Vec::new(),
        }
    }
}

/// A resolved server address: the base URL requests go to and the domain probes use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub base: Url,
    pub host: String,
}

impl Endpoint {
    /// Parses a bare host or an `http(s)` URL; paths, queries and credentials are refused.
    pub fn parse(server: &str) -> Result<Self, Error> {
        let server = server.trim().trim_end_matches('/');
        if server.is_empty() {
            return Err(Error::InvalidServer("empty".into()));
        }
        let with_scheme = if server.contains("://") {
            server.to_owned()
        } else {
            format!("https://{server}")
        };
        let base = Url::parse(&with_scheme).map_err(|e| Error::InvalidServer(e.to_string()))?;
        if !matches!(base.scheme(), "http" | "https") {
            return Err(Error::InvalidServer(format!(
                "unsupported scheme {}",
                base.scheme()
            )));
        }
        if !base.username().is_empty() || base.password().is_some() {
            return Err(Error::InvalidServer("credentials are not allowed".into()));
        }
        if base.path() != "/" || base.query().is_some() || base.fragment().is_some() {
            return Err(Error::InvalidServer("path or query is not allowed".into()));
        }
        let host = base
            .host_str()
            .ok_or_else(|| Error::InvalidServer("missing host".into()))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        Ok(Self { base, host })
    }

    /// The TCP port requests go to (scheme default when the URL names none).
    pub fn port(&self) -> u16 {
        self.base
            .port_or_known_default()
            .unwrap_or(if self.base.scheme() == "http" {
                80
            } else {
                443
            })
    }

    pub(crate) fn url(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        url.set_path(path);
        url
    }
}

/// Who operates an Interactsh endpoint, as declared by the operator.
///
/// It is never derived from an IP address or DNS answer: `Public` means a
/// third-party service whose operator can read callback contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Deployment {
    SelfHosted,
    Public,
}

impl Deployment {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SelfHosted => "self_hosted",
            Self::Public => "public",
        }
    }
}

impl std::str::FromStr for Deployment {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "self_hosted" => Ok(Self::SelfHosted),
            "public" => Ok(Self::Public),
            other => Err(format!(
                "unknown deployment {other:?} (self_hosted or public)"
            )),
        }
    }
}

/// Domains of the public Interactsh services run by ProjectDiscovery.
pub const KNOWN_PUBLIC_SERVERS: &[&str] = &[
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "interact.sh",
    "interactsh.com",
];

/// ProjectDiscovery's default public Interactsh servers (interactsh-client default list), in
/// failover order. Opt-in only: their operator sees every callback.
pub const PUBLIC_POOL: &[&str] = &[
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
];

/// True when `host` is, or is a subdomain of, a [`KNOWN_PUBLIC_SERVERS`] entry.
/// Such a host is public whatever deployment the operator declared.
pub fn is_known_public_server(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    KNOWN_PUBLIC_SERVERS
        .iter()
        .any(|d| host == *d || host.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
}

/// What the server said it offers, in its answer to a registration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Capabilities {
    pub upload: bool,
    pub upload_max_file_size: u64,
    pub upload_max_files: u32,
    pub ftp: bool,
}

/// Which bucket of the poll an interaction came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The server matched this session's id.
    #[default]
    Session,
    /// A listener that sees no host name (LDAP log, FTP, SMB, responder); every client of the token gets it.
    Shared,
    /// Any request for a name below the server's domains (`-wildcard`); every client of the token gets it.
    Wildcard,
}

/// One decrypted interaction as reported by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Interaction {
    #[serde(default)]
    pub protocol: String,
    /// `<correlation_id><nonce>` part of the queried name.
    #[serde(default)]
    pub unique_id: String,
    /// The whole queried subdomain.
    #[serde(default)]
    pub full_id: String,
    #[serde(default)]
    pub q_type: String,
    #[serde(default)]
    pub raw_request: String,
    #[serde(default)]
    pub raw_response: String,
    #[serde(default)]
    pub smtp_from: String,
    #[serde(default)]
    pub remote_address: String,
    #[serde(default)]
    pub timestamp: Option<Timestamp>,
    /// Which bucket of the poll it came from.
    #[serde(default)]
    pub source: Source,
    /// The probe it belongs to; `None` when nothing in it names one.
    #[serde(default)]
    pub nonce: Option<String>,
}

#[derive(Serialize)]
struct RegisterBody<'a> {
    #[serde(rename = "public-key")]
    public_key: &'a str,
    #[serde(rename = "secret-key")]
    secret_key: &'a str,
    #[serde(rename = "correlation-id")]
    correlation_id: &'a str,
}

#[derive(Deserialize, Default)]
struct RegisterResponse {
    #[serde(default)]
    #[allow(dead_code)]
    message: Option<String>,
    #[serde(default)]
    capabilities: Option<Capabilities>,
}

#[derive(Serialize)]
struct DeregisterBody<'a> {
    #[serde(rename = "correlation-id")]
    correlation_id: &'a str,
    #[serde(rename = "secret-key")]
    secret_key: &'a str,
}

/// A registered Interactsh session. Dropping it does not deregister.
pub struct Session {
    client: Client,
    endpoint: Endpoint,
    token: Option<HeaderValue>,
    correlation_id: String,
    secret_key: String,
    key: PrivateKey,
    public_key: String,
    domains: Mutex<Vec<String>>,
    lengths: IdLengths,
    capabilities: Mutex<Option<Capabilities>>,
    /// The server's clock when this process registered the session; `None` for a restored one.
    registered_at: Mutex<Option<Timestamp>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("endpoint", &self.endpoint.base.as_str())
            .field("correlation_id", &self.correlation_id)
            .field("lengths", &self.lengths)
            .finish_non_exhaustive()
    }
}

/// What a session needs to poll again after a process restart. Secret: holds the private key.
#[derive(Clone)]
pub struct SessionState {
    pub correlation_id: String,
    pub secret_key: String,
    /// PKCS#8 DER of the session's RSA private key.
    pub private_key_der: Vec<u8>,
    pub nonce_len: usize,
}

impl std::fmt::Debug for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionState")
            .field("correlation_id", &self.correlation_id)
            .field("nonce_len", &self.nonce_len)
            .finish_non_exhaustive()
    }
}

/// The HTTP client, endpoint and token header every request uses. The client is HTTP/1.1 only:
/// requests name payload hosts in the `Host` header, which HTTP/2 replaces with the authority
/// of the URL, so the server would only see its own name.
pub(crate) fn connect_parts(
    cfg: &Config,
) -> Result<(Client, Endpoint, Option<HeaderValue>), Error> {
    let endpoint = Endpoint::parse(&cfg.server)?;
    let token = match cfg
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        Some(t) => {
            let mut v = HeaderValue::from_str(t)
                .map_err(|_| Error::InvalidServer("token is not a valid header".into()))?;
            v.set_sensitive(true);
            Some(v)
        }
        None => None,
    };
    let mut builder = Client::builder()
        .timeout(cfg.timeout)
        .connect_timeout(cfg.timeout)
        .read_timeout(cfg.timeout)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none());
    builder = match cfg
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(p) => {
            builder.proxy(reqwest::Proxy::all(p).map_err(|e| Error::InvalidProxy(e.to_string()))?)
        }
        None => builder.no_proxy(),
    };
    for pin in &cfg.resolve {
        builder = builder.resolve_to_addrs(&pin.host, &pin.addrs);
    }
    Ok((builder.build()?, endpoint, token))
}

/// One request with the token header and the response body limit; statuses are left to callers.
pub(crate) async fn http_raw(
    token: Option<&HeaderValue>,
    req: reqwest::RequestBuilder,
) -> Result<(StatusCode, Vec<u8>), Error> {
    let (status, _, body) = http_with_headers(token, req).await?;
    Ok((status, body))
}

async fn open(
    token: Option<&HeaderValue>,
    mut req: reqwest::RequestBuilder,
) -> Result<reqwest::Response, Error> {
    if let Some(token) = token {
        req = req.header(AUTHORIZATION, token.clone());
    }
    Ok(req.send().await?)
}

async fn http_with_headers(
    token: Option<&HeaderValue>,
    req: reqwest::RequestBuilder,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), Error> {
    let mut resp = open(token, req).await?;
    let status = resp.status();
    let headers = std::mem::take(resp.headers_mut());
    let body = read_body(resp).await?;
    Ok((status, headers, body))
}

/// Everything the server holds for a session since its last poll. The server forgets the entries as
/// it answers, so the answer is read for as long as it arrives.
pub(crate) async fn fetch_entries(
    client: &Client,
    endpoint: &Endpoint,
    token: Option<&HeaderValue>,
    correlation_id: &str,
    secret_key: &str,
) -> Result<PollResponse, Error> {
    let mut resp = open_poll(client, endpoint, token, correlation_id, secret_key).await?;
    let mut body = PollBody::default();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => body.feed(&chunk)?,
            Ok(None) => return body.finish(),
            Err(e) => return body.cut_off().ok_or_else(|| e.into()),
        }
    }
}

/// Whether a session has entries of its own. What every client is handed is left unread: a new
/// client gets all of it that the server holds.
pub(crate) async fn has_entries(
    client: &Client,
    endpoint: &Endpoint,
    token: Option<&HeaderValue>,
    correlation_id: &str,
    secret_key: &str,
) -> Result<bool, Error> {
    let mut resp = open_poll(client, endpoint, token, correlation_id, secret_key).await?;
    let mut body = PollBody::default();
    while let Some(chunk) = resp.chunk().await? {
        body.feed(&chunk)?;
        if let Some(found) = body.has_data() {
            return Ok(found);
        }
    }
    Ok(!body.finish()?.data.is_empty())
}

async fn open_poll(
    client: &Client,
    endpoint: &Endpoint,
    token: Option<&HeaderValue>,
    correlation_id: &str,
    secret_key: &str,
) -> Result<reqwest::Response, Error> {
    let mut url = endpoint.url("/poll");
    url.query_pairs_mut()
        .append_pair("id", correlation_id)
        .append_pair("secret", secret_key);
    let resp = open(token, client.get(url).timeout(POLL_TIMEOUT)).await?;
    let status = resp.status();
    if status.is_success() {
        Ok(resp)
    } else {
        Err(status_error(status, &read_body(resp).await?))
    }
}

async fn read_body(mut resp: reqwest::Response) -> Result<Vec<u8>, Error> {
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(Error::Decode("response body too large".into()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(Error::Decode("response body too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The server's own clock, from the `Date` header of a response.
fn server_time(headers: &HeaderMap) -> Option<Timestamp> {
    let date = headers.get(DATE)?.to_str().ok()?;
    jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(date)
        .ok()
}

fn truncated_body(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    text.trim().chars().take(512).collect()
}

pub(crate) fn status_error(status: StatusCode, body: &[u8]) -> Error {
    if status == StatusCode::UNAUTHORIZED {
        Error::Unauthorized
    } else {
        Error::Status {
            status: status.as_u16(),
            body: truncated_body(body),
        }
    }
}

impl Session {
    /// Generates a keypair and ids, then `POST /register`s them. Picks new ids when the server
    /// says they are taken (short ids collide), at most 5 times.
    pub async fn register(cfg: &Config) -> Result<Self, Error> {
        let lengths = IdLengths::new(cfg.lengths.correlation, cfg.lengths.nonce)?;
        let (client, endpoint, token) = connect_parts(cfg)?;
        let key = crypto::generate_key()?;
        let public_key = crypto::public_key_field(&key)?;
        let domains = payload::normalize_domains(&endpoint.host, &cfg.domains);
        for _ in 0..5 {
            let correlation_id = id::correlation_id(lengths.correlation)?;
            let session = Self {
                client: client.clone(),
                endpoint: endpoint.clone(),
                token: token.clone(),
                correlation_id,
                secret_key: uuid::Uuid::new_v4().to_string(),
                key: key.clone(),
                public_key: public_key.clone(),
                domains: Mutex::new(domains.clone()),
                lengths,
                capabilities: Mutex::new(None),
                registered_at: Mutex::new(None),
            };
            match session.register_again().await {
                Ok(()) => return Ok(session),
                Err(Error::AlreadyRegistered) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::AlreadyRegistered)
    }

    /// Registers the current ids again. `Err(Error::AlreadyRegistered)`: the server still has the
    /// id. After a failed poll that means somebody else holds it; right after `restore` it means
    /// the session is still alive.
    pub async fn register_again(&self) -> Result<(), Error> {
        let body = RegisterBody {
            public_key: &self.public_key,
            secret_key: &self.secret_key,
            correlation_id: &self.correlation_id,
        };
        let req = self.client.post(self.endpoint.url("/register")).json(&body);
        let (status, headers, body) = http_with_headers(self.token.as_ref(), req).await?;
        if status == StatusCode::UNAUTHORIZED {
            return Err(Error::Unauthorized);
        }
        if status == StatusCode::BAD_REQUEST
            && String::from_utf8_lossy(&body)
                .to_ascii_lowercase()
                .contains("already exists")
        {
            return Err(Error::AlreadyRegistered);
        }
        if !status.is_success() {
            return Err(status_error(status, &body));
        }
        let response: RegisterResponse = serde_json::from_slice(&body)
            .map_err(|e| Error::Decode(format!("register body: {e}")))?;
        *self
            .capabilities
            .lock()
            .expect("capabilities lock is never held across a panic") = response.capabilities;
        *self
            .registered_at
            .lock()
            .expect("registration time lock is never held across a panic") = server_time(&headers);
        Ok(())
    }

    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn lengths(&self) -> IdLengths {
        self.lengths
    }

    /// `None`: the server said nothing (before v1.4), or this session was restored and never
    /// registered again.
    pub fn capabilities(&self) -> Option<Capabilities> {
        *self
            .capabilities
            .lock()
            .expect("capabilities lock is never held across a panic")
    }

    pub(crate) fn registered_at(&self) -> Option<Timestamp> {
        *self
            .registered_at
            .lock()
            .expect("registration time lock is never held across a panic")
    }

    /// The server's host, then `cfg.domains`, lower case, without repeats.
    pub fn domains(&self) -> Vec<String> {
        self.domains
            .lock()
            .expect("domains lock is never held across a panic")
            .clone()
    }

    /// Other domains of the server next to its own host, from now on. The registration, the
    /// probes handed out and their hits stay.
    pub fn set_domains(&self, extra: &[String]) {
        *self
            .domains
            .lock()
            .expect("domains lock is never held across a panic") =
            payload::normalize_domains(&self.endpoint.host, extra);
    }

    /// The ids and private key [`Session::restore`] needs to resume polling.
    pub fn state(&self) -> Result<SessionState, Error> {
        use rsa::pkcs8::EncodePrivateKey;
        let der = self
            .key
            .to_pkcs8_der()
            .map_err(|e| Error::Crypto(format!("encode private key: {e}")))?;
        Ok(SessionState {
            correlation_id: self.correlation_id.clone(),
            secret_key: self.secret_key.clone(),
            private_key_der: der.as_bytes().to_vec(),
            nonce_len: self.lengths.nonce,
        })
    }

    /// Rebuilds a registered session from [`Session::state`] without any network I/O.
    /// When the server lost the registration, [`Session::register_again`] restores it.
    /// Lengths come from `state`, not from `cfg.lengths`.
    pub fn restore(cfg: &Config, state: SessionState) -> Result<Self, Error> {
        use rsa::pkcs8::DecodePrivateKey;
        let cid = &state.correlation_id;
        if cid.len() < 3 || !id::is_xid(cid) {
            return Err(Error::Decode("bad correlation id".into()));
        }
        let lengths = IdLengths::new(cid.len(), state.nonce_len)
            .map_err(|e| Error::Decode(format!("bad session lengths: {e}")))?;
        let key = PrivateKey::from_pkcs8_der(&state.private_key_der)
            .map_err(|e| Error::Crypto(format!("decode private key: {e}")))?;
        let public_key = crypto::public_key_field(&key)?;
        let (client, endpoint, token) = connect_parts(cfg)?;
        let domains = payload::normalize_domains(&endpoint.host, &cfg.domains);
        Ok(Self {
            client,
            endpoint,
            token,
            correlation_id: state.correlation_id,
            secret_key: state.secret_key,
            key,
            public_key,
            domains: Mutex::new(domains),
            lengths,
            capabilities: Mutex::new(None),
            registered_at: Mutex::new(None),
        })
    }

    /// `POST /deregister`; the server forgets the correlation id and its interactions.
    pub async fn deregister(self) -> Result<(), Error> {
        let body = DeregisterBody {
            correlation_id: &self.correlation_id,
            secret_key: &self.secret_key,
        };
        let req = self
            .client
            .post(self.endpoint.url("/deregister"))
            .json(&body);
        self.send(req).await.map(drop)
    }

    pub(crate) fn client(&self) -> &Client {
        &self.client
    }

    pub(crate) fn key(&self) -> &PrivateKey {
        &self.key
    }

    pub(crate) fn secret_key(&self) -> &str {
        &self.secret_key
    }

    pub(crate) async fn send(&self, req: reqwest::RequestBuilder) -> Result<Vec<u8>, Error> {
        let (status, body) = self.request_raw(req).await?;
        if status.is_success() {
            Ok(body)
        } else {
            Err(status_error(status, &body))
        }
    }

    pub(crate) async fn request_raw(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        http_raw(self.token.as_ref(), req).await
    }

    pub(crate) async fn fetch(&self) -> Result<PollResponse, Error> {
        fetch_entries(
            &self.client,
            &self.endpoint,
            self.token.as_ref(),
            &self.correlation_id,
            &self.secret_key,
        )
        .await
    }
}

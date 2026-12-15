//! Pure-Rust client for the Interactsh v1 protocol (compatible with
//! `projectdiscovery/interactsh-server` v1.3.x).
//!
//! A [`Session`] registers an RSA-2048 public key under a random correlation id,
//! hands out probe domains with [`Session::next_probe`], polls encrypted
//! interactions with [`Session::poll`] and deregisters on [`Session::deregister`].
//!
//! The client never picks a server on its own and never follows redirects: the
//! caller decides which endpoint is allowed before any I/O happens.

#![forbid(unsafe_code)]

mod crypto;
mod id;
#[cfg(feature = "mock")]
pub mod mock;

use std::net::SocketAddr;
use std::time::Duration;

use jiff::Timestamp;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Client, StatusCode};
use rsa::PrivateKey;
use serde::{Deserialize, Serialize};
use url::Url;

pub use id::{CORRELATION_ID_LEN, NONCE_LEN};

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
fn error_chain(e: &reqwest::Error) -> String {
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

/// Largest poll or registration response body read, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 32 << 20;

/// The interactions of one poll. Entries that could not be decrypted or parsed are
/// counted in `skipped` instead of failing the poll: the server has already dropped them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PollBatch {
    pub interactions: Vec<Interaction>,
    pub skipped: usize,
}

/// Connection settings of one Interactsh endpoint.
#[derive(Debug, Clone)]
pub struct Config {
    /// Host (`oast.example.com`, implies `https://`) or `http(s)://host[:port]` URL.
    pub server: String,
    /// Sent verbatim as the `Authorization` header when set.
    pub token: Option<String>,
    /// Proxy for every request (`http://`, `https://`, `socks5://`). Without it the
    /// client connects directly and ignores the system proxy environment.
    pub proxy: Option<String>,
    /// Per-request timeout.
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

    fn url(&self, path: &str) -> Url {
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

/// A probe domain handed to a target; interactions on it carry `nonce`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Probe {
    pub nonce: String,
    /// `<correlation_id><nonce>.<server_host>`.
    pub domain: String,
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
}

impl Interaction {
    /// The probe nonce: `unique_id` minus the correlation-id prefix.
    pub fn nonce(&self) -> Option<&str> {
        let id = self.unique_id.get(CORRELATION_ID_LEN..)?;
        (!id.is_empty()).then_some(id)
    }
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

#[derive(Serialize)]
struct DeregisterBody<'a> {
    #[serde(rename = "correlation-id")]
    correlation_id: &'a str,
    #[serde(rename = "secret-key")]
    secret_key: &'a str,
}

#[derive(Deserialize, Default)]
struct PollResponse {
    #[serde(default)]
    data: Option<Vec<String>>,
    #[serde(default)]
    extra: Option<Vec<String>>,
    #[serde(default, rename = "tlddata", alias = "tld_data")]
    tld_data: Option<Vec<String>>,
    #[serde(default)]
    aes_key: Option<String>,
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
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("endpoint", &self.endpoint.base.as_str())
            .field("correlation_id", &self.correlation_id)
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
}

impl std::fmt::Debug for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionState")
            .field("correlation_id", &self.correlation_id)
            .finish_non_exhaustive()
    }
}

/// The HTTP client, endpoint and token header every request of a session uses.
fn connect_parts(cfg: &Config) -> Result<(Client, Endpoint, Option<HeaderValue>), Error> {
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

impl Session {
    /// Generates a keypair and ids, then `POST /register`s them.
    pub async fn register(cfg: &Config) -> Result<Self, Error> {
        let (client, endpoint, token) = connect_parts(cfg)?;
        let key = crypto::generate_key()?;
        let public_key = crypto::public_key_field(&key)?;
        let session = Self {
            client,
            endpoint,
            token,
            correlation_id: id::correlation_id()?,
            secret_key: uuid::Uuid::new_v4().to_string(),
            key,
            public_key,
        };
        session.register_again().await?;
        Ok(session)
    }

    /// Registers the current ids again (after a server restart lost them).
    pub async fn register_again(&self) -> Result<(), Error> {
        let body = RegisterBody {
            public_key: &self.public_key,
            secret_key: &self.secret_key,
            correlation_id: &self.correlation_id,
        };
        let req = self.client.post(self.endpoint.url("/register")).json(&body);
        self.send(req).await.map(drop)
    }

    /// Registers then deregisters a throwaway session: proves reachability and the token.
    pub async fn test_connection(cfg: &Config) -> Result<(), Error> {
        Self::register(cfg).await?.deregister().await
    }

    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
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
        })
    }

    /// Rebuilds a registered session from [`Session::state`] without any network I/O.
    /// When the server lost the registration, [`Session::register_again`] restores it.
    pub fn restore(cfg: &Config, state: SessionState) -> Result<Self, Error> {
        use rsa::pkcs8::DecodePrivateKey;
        let cid = &state.correlation_id;
        if cid.len() != id::CORRELATION_ID_LEN
            || !cid.bytes().all(|b| id::XID_ALPHABET.contains(&b))
        {
            return Err(Error::Decode("bad correlation id".into()));
        }
        let key = PrivateKey::from_pkcs8_der(&state.private_key_der)
            .map_err(|e| Error::Crypto(format!("decode private key: {e}")))?;
        let public_key = crypto::public_key_field(&key)?;
        let (client, endpoint, token) = connect_parts(cfg)?;
        Ok(Self {
            client,
            endpoint,
            token,
            correlation_id: state.correlation_id,
            secret_key: state.secret_key,
            key,
            public_key,
        })
    }

    /// A fresh probe; every call returns a different nonce.
    pub fn next_probe(&self) -> Result<Probe, Error> {
        let nonce = id::nonce()?;
        let domain = format!("{}{}.{}", self.correlation_id, nonce, self.endpoint.host);
        Ok(Probe { nonce, domain })
    }

    /// `GET /poll` and decrypts every interaction received since the last poll.
    pub async fn poll(&self) -> Result<PollBatch, Error> {
        let mut url = self.endpoint.url("/poll");
        url.query_pairs_mut()
            .append_pair("id", &self.correlation_id)
            .append_pair("secret", &self.secret_key);
        let body = self.send(self.client.get(url)).await?;
        let resp: PollResponse = if body.iter().all(u8::is_ascii_whitespace) {
            PollResponse::default()
        } else {
            serde_json::from_slice(&body).map_err(|e| Error::Decode(format!("poll body: {e}")))?
        };
        let mut batch = PollBatch::default();
        let data = resp.data.unwrap_or_default();
        if !data.is_empty() {
            let key_b64 = resp
                .aes_key
                .as_deref()
                .ok_or_else(|| Error::Decode("poll body missing aes_key".into()))?;
            let aes_key = crypto::decrypt_aes_key(&self.key, key_b64)?;
            for entry in &data {
                match decrypt_interaction(&aes_key, entry) {
                    Ok(it) => batch.interactions.push(it),
                    Err(_) => batch.skipped += 1,
                }
            }
        }
        for plain in resp.extra.into_iter().chain(resp.tld_data).flatten() {
            match parse_interaction(plain.as_bytes()) {
                Ok(it) => batch.interactions.push(it),
                Err(_) => batch.skipped += 1,
            }
        }
        Ok(batch)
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

    async fn send(&self, mut req: reqwest::RequestBuilder) -> Result<Vec<u8>, Error> {
        if let Some(token) = &self.token {
            req = req.header(AUTHORIZATION, token.clone());
        }
        let mut resp = req.send().await?;
        let status = resp.status();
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
        if status == StatusCode::UNAUTHORIZED {
            return Err(Error::Unauthorized);
        }
        if !status.is_success() {
            let text = String::from_utf8_lossy(&body);
            let text: String = text.trim().chars().take(512).collect();
            return Err(Error::Status {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(body)
    }
}

/// interactsh-server v1.x encrypts with AES-CTR; older releases used AES-CFB.
/// Both share the first keystream block, so the mode is chosen by which one
/// yields a valid interaction.
fn decrypt_interaction(aes_key: &[u8], entry: &str) -> Result<Interaction, Error> {
    let plain = crypto::decrypt_entry(aes_key, entry, crypto::Mode::Ctr)?;
    match parse_interaction(&plain) {
        Ok(it) => Ok(it),
        Err(err) => crypto::decrypt_entry(aes_key, entry, crypto::Mode::Cfb)
            .ok()
            .and_then(|p| parse_interaction(&p).ok())
            .ok_or(err),
    }
}

fn parse_interaction(plain: &[u8]) -> Result<Interaction, Error> {
    serde_json::from_slice(plain).map_err(|e| Error::Decode(format!("interaction json: {e}")))
}

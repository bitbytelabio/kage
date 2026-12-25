//! Error types of `kage-proxy`.

use std::error::Error as StdError;
use std::fmt::{self, Write as _};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use http::uri::InvalidUri;
use kage_engine::ProxyError;
use kage_hook::CompileError;
#[cfg(target_os = "linux")]
use nix::errno::Errno;
use reqwest::header::InvalidHeaderValue;

use crate::export::har::HAR_VERSION;
use crate::listener::transparent::{AF_INET, SOCKADDR_IN_SIZE};
use crate::repeater::MAX_REPLAY_HEADERS;
use crate::store::MIN_TRIGRAM;
use crate::store::sqlite_pool::DbError;

/// Error returned by a caller-supplied callback (evidence consumer, archive state resolver).
pub type BoxError = Box<dyn StdError + Send + Sync + 'static>;

/// Result alias of `kage-proxy`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Error of the traffic store, its listeners, archives, HAR import/export and replay.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A filesystem operation failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The SQLite index failed (`Error::Db(DbError::NoRows)` when a row is missing).
    #[error(transparent)]
    Db(#[from] DbError),
    /// The MITM proxy failed to start or serve.
    #[error(transparent)]
    Proxy(#[from] ProxyError),
    #[error("restrict the MITM CA key: {source}")]
    RestrictCaKey { source: io::Error },
    /// The global egress proxy URL was rejected.
    #[error(transparent)]
    ProxyUrl(#[from] ProxyUrlError),

    /// A placeholder of a sensitive rule's value cannot be replaced; nothing was sent.
    #[error("{reason}")]
    Placeholder { reason: String },
    #[error("host is a required parameter")]
    HostRequired,
    #[error("cannot parse host: {raw:?}")]
    UnparsableHost { raw: String },
    #[error("invalid port: {port:?}")]
    InvalidPort { port: String },

    #[error("invalid blob hash")]
    InvalidBlobHash,
    #[error("blob {hash} does not exist")]
    BlobNotFound { hash: String },
    #[error("exchange {id} has no body record")]
    NoBodyRecord { id: String },
    #[error("the current instance has no full-text index; body search is unavailable")]
    BodySearchUnavailable,
    #[error("body search keyword needs at least {MIN_TRIGRAM} characters (currently {len})")]
    BodySearchTooShort { len: usize },
    #[error(r#"direction must be "c2s", "s2c" or empty"#)]
    BadStreamDirection,
    #[error("invalid cursor {cursor:?} (pass a previous page's `next`)")]
    InvalidCursor { cursor: String },

    #[error("invalid legacy path {rel:?}")]
    InvalidLegacyPath { rel: String },
    #[error("invalid legacy traffic path")]
    InvalidLegacyTrafficPath,
    #[error("legacy traffic header too large")]
    LegacyHeaderTooLarge,
    /// Reading the evidence of one exchange failed.
    #[error("traffic {id}: {source}")]
    ReadEvidence { id: String, source: Box<Error> },
    /// The evidence consumer passed to `Traffic::read_evidence` failed.
    #[error(transparent)]
    EvidenceConsumer(BoxError),

    #[error("invalid url {url:?}")]
    InvalidUrl { url: String },
    #[error("empty method for {url:?}")]
    EmptyMethod { url: String },
    #[error("invalid method {method:?}")]
    InvalidMethod { method: String },
    #[error("invalid header name {name:?}")]
    InvalidHeaderName { name: String },
    #[error("header {name} contains a line break")]
    HeaderLineBreak { name: String },

    /// Writing a captured exchange into the index failed.
    #[error(transparent)]
    Record(#[from] RecordError),
    #[error(transparent)]
    RawCapture(#[from] RawCaptureError),

    #[error(transparent)]
    EncodeArchive(serde_json::Error),
    #[error(transparent)]
    DecodeArchive(serde_json::Error),
    #[error("unsupported traffic archive version {version}")]
    UnsupportedArchiveVersion { version: i32 },
    #[error("invalid archived traffic blob {hash:?}")]
    InvalidArchivedBlob { hash: String },
    #[error("traffic blob checksum mismatch: {hash}")]
    BlobChecksumMismatch { hash: String },

    /// The HAR document was rejected as a whole.
    #[error("invalid HAR: {0}")]
    InvalidHar(#[from] HarError),
    /// A Burp XML or mitmproxy dump was rejected as a whole.
    #[error("{0}")]
    InvalidImport(String),
    /// The spec document was rejected as a whole.
    #[error("invalid spec: {0}")]
    InvalidSpec(#[from] SpecError),
    /// The exchange cannot be rendered as a snippet.
    #[error("snippet: {0}")]
    Snippet(#[from] SnippetError),
    #[error(transparent)]
    EncodeHarEntry(serde_json::Error),

    #[error(transparent)]
    Replay(#[from] ReplayError),

    #[error("socks5 listen {addr}: {source}")]
    ListenSocks5 { addr: String, source: io::Error },
    #[error("socks5 listener already running")]
    Socks5AlreadyRunning,
    #[error("quic reverse listen {addr}: {source}")]
    ListenQuicReverse { addr: String, source: io::Error },
    #[error("quic reverse listener already running")]
    QuicReverseAlreadyRunning,
    #[error("dns listen {addr}: {source}")]
    ListenDns { addr: String, source: io::Error },
    #[error("DNS listener already running")]
    DnsAlreadyRunning,
    #[error("reverse listen {addr}: {source}")]
    ListenReverse { addr: String, source: io::Error },
    #[error("invalid network rule: {0}")]
    NetRule(String),
    #[error(transparent)]
    TransparentTcp(#[from] TransparentTcpError),
    #[error(transparent)]
    TcpReverse(#[from] TcpReverseError),
    #[error("TUN: {0}")]
    Tun(String),
    #[error("local capture: {0}")]
    Local(String),
    #[error(transparent)]
    TransparentUdp(#[from] TransparentUdpError),
    #[error(transparent)]
    WireGuard(#[from] WireGuardError),

    #[error(transparent)]
    Cleanup(#[from] CleanupError),
    /// Several independent failures, one per line.
    #[error("{}", join_lines(.0))]
    Multiple(Vec<Error>),
}

impl Error {
    /// Folds collected failures: none is `Ok`, one is itself, several are [`Error::Multiple`].
    pub(crate) fn from_all(mut errs: Vec<Error>) -> Result<()> {
        if errs.len() > 1 {
            return Err(Self::Multiple(errs));
        }
        errs.pop().map_or(Ok(()), Err)
    }
}

fn join_lines(errs: &[Error]) -> impl fmt::Display + '_ {
    fmt::from_fn(move |f| {
        for (i, e) in errs.iter().enumerate() {
            if i > 0 {
                f.write_char('\n')?;
            }
            write!(f, "{e}")?;
        }
        Ok(())
    })
}

/// A rejected global egress proxy URL.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyUrlError {
    #[error("proxy {raw:?} is missing a scheme (use http://, https://, or socks5://)")]
    MissingScheme { raw: String },
    #[error("parse proxy address {raw:?}: {source}")]
    Parse {
        raw: String,
        source: url::ParseError,
    },
    #[error("unsupported proxy scheme {scheme:?} (use http, https, or socks5)")]
    UnsupportedScheme { scheme: String },
    #[error("proxy {raw:?} is missing a host")]
    MissingHost { raw: String },
    #[error("wireguard upstream: {reason}")]
    WireGuard { reason: String },
}

/// The recording step that failed while writing an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordStep {
    BeginTx,
    ClearRewriteTrace,
    WriteIndex,
    FetchRowid,
    WriteBody,
    RegisterBlobRef,
    WriteRewriteTrace,
    WriteVersion,
    QueueFullText,
    WriteFullText,
    Commit,
}

impl RecordStep {
    /// The step as worded in error messages and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeginTx => "beginning transaction",
            Self::ClearRewriteTrace => "clearing rewrite trace",
            Self::WriteIndex => "writing index",
            Self::FetchRowid => "fetching rowid",
            Self::WriteBody => "writing body",
            Self::RegisterBlobRef => "registering blob reference",
            Self::WriteRewriteTrace => "writing rewrite trace",
            Self::WriteVersion => "writing the other version",
            Self::QueueFullText => "queueing full-text index",
            Self::WriteFullText => "writing full-text index",
            Self::Commit => "committing",
        }
    }
}

/// Writing a captured exchange failed at `step`.
#[derive(Debug, thiserror::Error)]
#[error("{}: {source}", .step.as_str())]
pub struct RecordError {
    pub step: RecordStep,
    pub source: DbError,
}

impl RecordError {
    /// `map_err` adapter tagging a database failure with `step`.
    pub(crate) fn at(step: RecordStep) -> impl FnOnce(DbError) -> Self {
        move |source| Self { step, source }
    }
}

/// Persisting a raw TCP stream or UDP datagram failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RawCaptureError {
    #[error("begin raw tcp tx: {source}")]
    BeginTcpTx { source: DbError },
    #[error("insert raw_tcp_streams: {source}")]
    InsertTcpStream { source: DbError },
    #[error("register raw tcp blob ref: {source}")]
    RegisterTcpBlobRef { source: DbError },
    #[error("commit raw tcp tx: {source}")]
    CommitTcpTx { source: DbError },
    #[error("invalid raw udp direction {direction:?}")]
    InvalidUdpDirection { direction: String },
    #[error("begin raw udp tx: {source}")]
    BeginUdpTx { source: DbError },
    #[error("insert raw_udp_datagrams: {source}")]
    InsertUdpDatagram { source: DbError },
    #[error("register raw udp blob ref: {source}")]
    RegisterUdpBlobRef { source: DbError },
    #[error("commit raw udp tx: {source}")]
    CommitUdpTx { source: DbError },
}

/// Why a spec document was rejected by [`crate::Traffic::import_spec`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SpecError {
    #[error("empty document")]
    Empty,
    #[error("document exceeds {limit} bytes")]
    TooLarge { limit: usize },
    #[error("malformed JSON or YAML: {0}")]
    Malformed(String),
    #[error(
        "not an OpenAPI 3, Swagger 2, Postman v2.1, GraphQL (SDL or introspection) or WSDL document"
    )]
    UnknownFormat,
    #[error("no absolute http(s) base URL: set base_url")]
    NoBaseUrl,
}

/// Why an exchange cannot be rendered by [`crate::Traffic::export_snippet`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SnippetError {
    #[error("request body exceeds {limit} bytes")]
    BodyTooLarge { limit: usize },
    #[error("exchange is not an http(s) request")]
    NotHttp,
}

/// Why a HAR document was rejected (rendered after `invalid HAR: `).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HarError {
    #[error("empty HAR document")]
    Empty,
    #[error("malformed JSON: {source}")]
    MalformedJson { source: serde_json::Error },
    #[error("malformed JSON: trailing content after HAR object")]
    TrailingContent,
    #[error("missing log object")]
    MissingLog,
    #[error("unsupported HAR version {version:?} (expected {HAR_VERSION})")]
    UnsupportedVersion { version: String },
    #[error("missing log.entries")]
    MissingEntries,
    #[error("HAR contains {count} entries, exceeding limit of {limit}")]
    TooManyEntries { count: usize, limit: usize },
}

/// Operator replay failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReplayError {
    /// The request was rejected before anything was sent (HTTP 400).
    #[error("invalid replay request: {0}")]
    Invalid(#[from] InvalidReplay),
    /// The request body is over the configured `repeater.max_request_mib` (HTTP 413).
    #[error("replay body too large: body is {len} bytes, over the {limit}-byte limit")]
    BodyTooLarge { len: usize, limit: usize },
    #[error("replay nonce: {source}")]
    Nonce { source: getrandom::Error },
    #[error("replay nonce: invalid header value")]
    NonceHeader { source: InvalidHeaderValue },
    /// Sending the request or reading its response failed.
    #[error("replay {method} {target}: {source}")]
    Failed {
        method: String,
        target: String,
        source: ReplayFailure,
    },
    #[error("proxy address: {source}")]
    ProxyAddress { source: url::ParseError },
    #[error("proxy address: {}", chain(.source))]
    ProxyConfig { source: reqwest::Error },
    #[error("proxy CA: {source}")]
    ReadProxyCa { source: io::Error },
    #[error("proxy CA: no certificate in {}", .path.display())]
    NoProxyCaCert { path: PathBuf },
    #[error("proxy CA: {}", chain(.source))]
    ProxyCaCert { source: reqwest::Error },
    #[error("replay client: {}", chain(.source))]
    BuildClient { source: reqwest::Error },
    /// Fingerprint mode needs the client fingerprint of the parent exchange.
    #[error("no client TLS fingerprint recorded for exchange {exchange_id:?}")]
    FingerprintUnavailable { exchange_id: String },
    /// Persona refresh failed (no macro, the macro failed, or nothing was extracted).
    #[error("persona {key}: {reason}")]
    Persona { key: String, reason: String },
    /// The request's final bytes failed the [`crate::WireCheck`]; nothing was sent.
    #[error("scope: {reason}")]
    Blocked { reason: String },
}

/// Why a replay request was rejected (rendered after `invalid replay request: `).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidReplay {
    #[error("method must be set and cannot be CONNECT")]
    MissingMethod,
    #[error("method {method:?} is not a valid token")]
    InvalidMethod { method: String },
    #[error("url: {source}")]
    InvalidUri { source: InvalidUri },
    #[error("url: {source}")]
    ParseUrl { source: url::ParseError },
    #[error("url must be absolute http or https")]
    NotHttp,
    #[error("url has no host")]
    NoHost,
    #[error("HTTP/3 needs an https url")]
    Http3NeedsHttps,
    #[error("unknown browser profile {id:?}")]
    UnknownProfile { id: String },
    #[error("browser profiles need the browser-fingerprint feature")]
    ProfileNeedsFingerprint,
    #[error("url must not carry user info; send an Authorization header instead")]
    UserInfo,
    #[error("{count} headers, over the limit of {MAX_REPLAY_HEADERS}")]
    TooManyHeaders { count: usize },
    #[error("invalid header name {name:?}")]
    InvalidHeaderName { name: String },
    #[error("header {name} contains a line break")]
    HeaderLineBreak { name: String },
    #[error("Upgrade requests cannot be replayed")]
    Upgrade,
    #[error(
        "Host {host:?} differs from the URL host {target_host:?}; the replay would contact or record a different host than the URL says, so edit the URL instead"
    )]
    HostMismatch { host: String, target_host: String },
    #[error("header {name} has an invalid value")]
    InvalidHeaderValue { name: String },
    #[error("invalid Host {host:?}")]
    InvalidHost { host: String },
    #[error("raw request: {reason}")]
    RawRequest { reason: String },
    /// A placeholder of a sensitive rule's value cannot be replaced.
    #[error("{reason}")]
    Placeholder { reason: String },
    #[error("mode {mode} cannot send a raw request")]
    RawNeedsDirect { mode: &'static str },
}

/// How sending a replay or reading its response failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReplayFailure {
    #[error("context deadline exceeded")]
    Timeout,
    #[error("{}", chain(.0))]
    Send(#[source] reqwest::Error),
    #[error("reading response: context deadline exceeded")]
    ReadTimeout,
    #[error("reading response: {}", chain(.0))]
    Read(#[source] reqwest::Error),
    /// A direct (raw or fingerprint) send failed.
    #[error("{0}")]
    Wire(String),
}

/// The error and its source chain on one line (build it from `without_url()` errors).
fn chain(e: &reqwest::Error) -> impl fmt::Display + '_ {
    fmt::from_fn(move |f| {
        let mut msg = e.to_string();
        let mut src = e.source();
        while let Some(s) = src {
            let text = s.to_string();
            if !msg.contains(&text) {
                let _ = write!(msg, ": {text}");
            }
            src = s.source();
        }
        f.write_str(&msg)
    })
}

/// WireGuard listener, key file or peer failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WireGuardError {
    #[error("listen WireGuard on {addr}: {source}")]
    Bind { addr: String, source: io::Error },
    #[error("WireGuard listener already running on {addr}")]
    AlreadyRunning { addr: SocketAddr },
    #[error("WireGuard peer name {name:?} must be 1-64 characters of [A-Za-z0-9._-]")]
    InvalidPeerName { name: String },
    #[error("WireGuard peer {name:?} already exists")]
    PeerExists { name: String },
    #[error("WireGuard peer {name:?} not found")]
    PeerNotFound { name: String },
    #[error("WireGuard address pool 10.66.0.2-10.66.0.254 is exhausted")]
    PeerLimit,
    #[error("WireGuard key file {}: {reason}", path.display())]
    KeyFile { path: PathBuf, reason: String },
    #[error("generate WireGuard key: {0}")]
    KeyGen(getrandom::Error),
    #[error("WireGuard netstack: {0}")]
    Netstack(io::Error),
    #[error("the WireGuard listener is not running")]
    NotRunning,
    #[error("WireGuard peer tag {tag:?} must be 1-64 characters of [A-Za-z0-9._-]")]
    InvalidPeerTag { tag: String },
    /// A wg-quick config of an upstream tunnel was rejected. Never quotes a key's value.
    #[error("WireGuard config: {reason}")]
    ClientConfig { reason: String },
    #[error(
        "WireGuard tunnel name {name:?} must be 1-64 characters of [a-z0-9._-] and start with a letter or digit"
    )]
    InvalidUpstreamName { name: String },
    #[error("no WireGuard tunnel {name:?} is configured")]
    UnknownUpstream { name: String },
    #[error("WireGuard upstream bridge: {0}")]
    Bridge(io::Error),
}

/// Transparent UDP inbound failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransparentUdpError {
    #[error("transparent UDP inbound (TPROXY) is only supported on Linux")]
    NotLinux,
    #[error("listen transparent UDP on {addr}: {source}")]
    Bind { addr: String, source: io::Error },
    #[error("transparent UDP listener already running")]
    AlreadyRunning,
}

/// TCP reverse listener failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TcpReverseError {
    #[error("TCP reverse target {target:?} must be host:port")]
    InvalidTarget { target: String },
    #[error("listen TCP reverse on {addr}: {source}")]
    Listen { addr: String, source: io::Error },
}

/// Transparent TCP inbound failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransparentTcpError {
    #[error("transparent TCP needs Linux or macOS")]
    Unsupported,
    #[cfg(target_os = "macos")]
    #[error("pf state lookup: {source}")]
    Natlook { source: io::Error },
    #[error("transparent TCP inbound currently supports IPv4 only; IPv6 is not covered")]
    Ipv6Unsupported,
    #[error("short SO_ORIGINAL_DST buffer: got {len} bytes, want {SOCKADDR_IN_SIZE}")]
    ShortOriginalDst { len: usize },
    #[error("unsupported SO_ORIGINAL_DST address family {family} (want AF_INET={AF_INET})")]
    UnsupportedFamily { family: u16 },
    #[error("unsupported SO_ORIGINAL_DST address family {family}")]
    UnsupportedSocketFamily { family: u16 },
    #[error("invalid SO_ORIGINAL_DST port {port}")]
    InvalidPort { port: i32 },
    #[error("invalid SO_ORIGINAL_DST IPv4 address {ip}")]
    InvalidAddress { ip: Ipv4Addr },
    #[cfg(target_os = "linux")]
    #[error("getsockopt(SO_ORIGINAL_DST): {source}")]
    GetOriginalDst { source: Errno },
    #[error("invalid transparent TCP listen address {addr:?}")]
    InvalidListenAddr { addr: String },
    #[error("listen transparent TCP on {addr}: {source}")]
    Listen { addr: String, source: io::Error },
    #[error("listen transparent TCP on {addr}: no IPv4 address resolved")]
    NoIpv4Resolved { addr: String },
    #[error("transparent TCP listener already running on {addr}")]
    AlreadyRunning { addr: SocketAddr },
}

/// Host deletion, staging, crash recovery and index compaction failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CleanupError {
    #[error("archive and task ids must be positive")]
    InvalidArchiveIds,
    #[error("delete full-text index: {source}")]
    DeleteFullText { source: DbError },
    #[error("delete bodies: {source}")]
    DeleteBodies { source: DbError },
    #[error("delete stream messages: {source}")]
    DeleteStreamMessages { source: DbError },
    #[error("delete rewrite trace: {source}")]
    DeleteRewriteTrace { source: DbError },
    #[error("delete other versions: {source}")]
    DeleteVersions { source: DbError },
    #[error("delete blob references: {source}")]
    DeleteBlobRefs { source: DbError },
    #[error("delete scope view rows: {source}")]
    DeleteScopeRows { source: DbError },
    #[error("delete index rows: {source}")]
    DeleteIndexRows { source: DbError },
    #[error("roll back traffic index: {source}")]
    RollbackIndex { source: DbError },
    #[error("commit traffic index deletion: {source}")]
    CommitIndexDeletion { source: DbError },
    #[error("reclaim traffic blob: {source}")]
    ReclaimBlob { source: DbError },
    #[error("inspect legacy traffic directory {}: {source}", .path.display())]
    InspectLegacyDir { path: PathBuf, source: io::Error },
    #[error("create traffic staging directory: {source}")]
    CreateStagingDir { source: io::Error },
    #[error(transparent)]
    WriteStagingJournal(io::Error),
    #[error("move out legacy traffic directory {}: {source}", .path.display())]
    MoveOutLegacyDir { path: PathBuf, source: io::Error },
    #[error("restore destination already exists: {}", .path.display())]
    RestoreDestinationExists { path: PathBuf },
    #[error("inspect restore destination {}: {source}", .path.display())]
    InspectRestoreDestination { path: PathBuf, source: io::Error },
    #[error("restore {}: {source}", .path.display())]
    Restore { path: PathBuf, source: io::Error },
    #[error("remove traffic stage: {source}")]
    RemoveStage { source: io::Error },
    #[error("read traffic staging journal {}: {source}", .dir.display())]
    ReadStagingJournal {
        dir: PathBuf,
        source: serde_json::Error,
    },
    #[error("traffic staging journal {} has unsupported version {version}", .dir.display())]
    UnsupportedJournalVersion { dir: PathBuf, version: i32 },
    #[error("traffic staging journal contains an out-of-bounds path: {}", .dir.display())]
    JournalPathOutOfBounds { dir: PathBuf },
    #[error("no state resolver for traffic archive {archive_id}")]
    NoArchiveStateResolver { archive_id: i64 },
    /// The archive state resolver passed to `Traffic::recover_host_delete_stages` failed.
    #[error(transparent)]
    ArchiveStateResolver(BoxError),
    #[error("merge full-text index: {source}")]
    MergeFullText { source: DbError },
    #[error("compact index: {source}")]
    CompactIndex { source: DbError },
    #[error("truncate WAL: {source}")]
    TruncateWal { source: DbError },
    #[error("reclaim free index pages: {source}")]
    ReclaimFreePages { source: DbError },
}

/// A tampering hook definition that does not compile.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HookError {
    #[error("name cannot be empty")]
    EmptyName,
    #[error("phase must be request, response or ws_message")]
    InvalidPhase,
    #[error("ws_message hooks match on host, methods, url_regex and headers only")]
    WsMatchers,
    #[error("scope and direction matchers apply to rewrite rules only")]
    RuleOnlyMatchers,
    #[error("matchers: {0}")]
    Matchers(#[source] kage_rewrite::Error),
    #[error(transparent)]
    Compile(#[from] CompileError),
}

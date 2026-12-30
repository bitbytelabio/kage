//! Burp-style proxy: the MITM proxy (`kage-engine`, ADR-018, ADR-034), SOCKS5, transparent and
//! WireGuard listeners, the SQLite exchange history with its blob store, intercept, rewrite rules, tamper
//! hooks (`kage-hook`, `kage-rewrite`), HAR import/export and the Repeater. Dialing and pacing
//! are injected by the embedder ([`DialFn`], [`Pacer`]).

#![forbid(unsafe_code)]

mod aggregate;
mod capture;
mod encoding;
mod error;
mod export;
mod failure;
mod guard;
mod intercept;
mod internal_page;
mod listener;
mod net;
mod net_rules;
mod pace;
mod query;
mod repeater;
mod rewrite;
mod store;
mod wg_upstream;
mod ws_client;
mod ws_live;
mod ws_replay;

pub use aggregate::{Extracted, ExtractedValue, Group, GroupBy, Grouped, Selection, Top};
pub use capture::external::{ExternalExchange, RawExchange};
pub use capture::stream::{StreamMessage, StreamMessagePage, stream_tool_preview};
pub use encoding::{
    DecodeError, Decoded, content_coding, decode_body, decode_body_exact, decode_coding,
    decoding_reader, index_body,
};
pub use error::{
    BoxError, CleanupError, Error, HarError, HookError, InvalidReplay, ProxyUrlError,
    RawCaptureError, RecordError, RecordStep, ReplayError, ReplayFailure, Result, SnippetError,
    SpecError, TcpReverseError, TransparentTcpError, TransparentUdpError, WireGuardError,
};
pub use export::archive::{ArchiveExchange, ArchiveSnapshot};
pub use export::foreign::{MAX_BURP, MAX_MITM};
pub use export::har::{
    DEFAULT_HAR_MAX_EXPORT_BYTES, DEFAULT_HAR_MAX_EXPORT_ENTRIES,
    DEFAULT_HAR_MAX_EXPORT_JSON_BYTES, DEFAULT_HAR_MAX_IMPORT_BYTES,
    DEFAULT_HAR_MAX_IMPORT_ENTRIES, HAR_VERSION, Har, HarCache, HarContent, HarCookie, HarCreator,
    HarEntry, HarExportMeta, HarExportOptions, HarHeader, HarImportError, HarImportOptions,
    HarImportResult, HarLog, HarParam, HarPostData, HarRequest, HarResponse, HarTimings,
};
pub use export::snippet::{MAX_SNIPPET_BODY, SnippetFormat};
pub use export::spec::{
    DEFAULT_SPEC_MAX_OPERATIONS, MAX_SPEC_BYTES, SpecImportError, SpecImportOptions,
    SpecImportResult, spec_targets,
};
pub use failure::{FailedRequest, FailureHook};
pub use guard::{GuardedRequest, RequestGuard};
pub use intercept::{
    AnnotateError, Annotation, HOLD_FILTER_BUDGET, Hold, HoldCtx, HoldFilter, HoldHook, Intercept,
    InterceptConfig, InterceptEdit, InterceptError, InterceptItem, InterceptPhase, InterceptSource,
    PhaseRules, host_matches, item_url, source_selected,
};
pub use internal_page::INTERNAL_PAGE_URL;
pub use kage_engine::{
    ClientCertRule, Pkcs11Spec, UpstreamH3, UpstreamTlsPolicy, load_ca_bundle, load_client_cert,
    load_pkcs11_key, p12_to_pem,
};
pub use kage_query::Sides;
pub use kage_wire::Resolve;
pub use listener::dns::DnsConfig;
#[cfg(target_os = "linux")]
pub use listener::local::{LOCAL_ADDRESS, LOCAL_GATEWAY, LocalConfig, MAX_LOCAL_CAPTURES};
pub use listener::quic_reverse::{DEFAULT_QUIC_REVERSE_IDLE, QuicReverseConfig};
pub use listener::raw_tcp::{RawTcpCapture, RawTcpFilter, RawTcpStream};
pub use listener::raw_udp::{RawUdpCapture, RawUdpDatagram, RawUdpFilter};
pub use listener::socks5::{
    DEFAULT_SOCKS5_ADDR, DEFAULT_SOCKS5_DIAL_TIMEOUT, DEFAULT_SOCKS5_HANDSHAKE_TIMEOUT,
    DEFAULT_SOCKS5_IDLE_TIMEOUT, DEFAULT_SOCKS5_MAX_BYTES_PER_DIR, DEFAULT_SOCKS5_MAX_CONCURRENT,
    DEFAULT_SOCKS5_PACE_TIMEOUT, DEFAULT_SOCKS5_PREVIEW_BYTES, DEFAULT_SOCKS5_UDP_IDLE_TIMEOUT,
    DEFAULT_SOCKS5_UDP_MAX_BYTES, DEFAULT_SOCKS5_UDP_MAX_DATAGRAM_SIZE,
    DEFAULT_SOCKS5_UDP_MAX_DATAGRAMS, OnRecordTcpFn, OnRecordUdpFn, Socks5Config,
};
pub use listener::socks5_udp::{Socks5UdpError, build_socks5_udp_packet, parse_socks5_udp_header};
pub use listener::tcp_reverse::TcpReverseConfig;
pub use listener::transparent::{
    DEFAULT_TRANSPARENT_TCP_ADDR, OrigDstFn, TransparentTcpConfig, is_self_redirect,
    parse_original_dst_ipv4,
};
pub use listener::transparent_udp::{DEFAULT_TRANSPARENT_UDP_ADDR, TransparentUdpConfig};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use listener::tun::TunConfig;
pub use listener::wireguard::{
    DEFAULT_WIREGUARD_ADDR, WIREGUARD_TUNNEL_ADDR, WireGuardConfig, WireGuardPeer,
    WireGuardPeerStatus, WireGuardStatus, system_dns_upstream,
};
pub use net::{
    AsyncConn, BoxConn, CancellationToken, DialError, DialFn, HintDialFn, RouteFn, Udp4ResolverFn,
    direct_dialer, gated_dialer, gated_udp4_resolver, routed_dialer, system_udp4_resolver,
};
pub use net_rules::{CompiledNet, UpstreamRoute};
pub use pace::{NoopPacer, PACE_WAIT_MAX, PaceGuard, Pacer};
pub use query::{
    ANNOTATED_IDS, Annotations, MAX_DEEP_SCAN, MAX_QUERY_SCAN, NoAnnotations, QueryError, QueryRow,
    RowFilter, ScanPage, mask_text,
};
pub use repeater::{
    DEFAULT_MAX_REPLAY_BODY, DEFAULT_MAX_REPLAY_RESPONSE, FingerprintSummary, MAX_REPLAY_HEADERS,
    MAX_REPLAY_LIMIT, MacroAdmit, MacroBrowser, MacroExpand, MacroGate, REPLAY_NONCE_HEADER,
    RawEdit, ReplayHeader, ReplayHttp, ReplayLimits, ReplayMode, ReplayProgress, ReplayRequest,
    ReplayResult, ReplayStage, WireCheck,
};
pub use rewrite::flow::RewriteTraceRow;
pub use rewrite::hooks::{
    DEFAULT_HOOK_TIMEOUT, DEFAULT_PHASE_HOOK_TIMEOUT, HookDef, HookSet, WsApply, compile_hooks,
    dry_run_hook, dry_run_ws_hook, validate_hook_def,
};
pub use rewrite::mask::MASK;
pub use rewrite::secrets::Secrets;
pub use rewrite::unmask::MaskedRequest;
pub use store::cleanup::{ArchiveHostDelete, HostDeleteStage};
pub use store::evidence::{EvidenceExchange, ProbeResponse, Release, ScanView};
pub use store::sqlite_pool::{DbError, PooledConn, SqlitePool, TextBytes, TxGuard};
pub use store::{
    BlobLocation, BodyRead, BodySide, EditedBy, Edits, ExchangeEvent, ExchangeMeta, ExchangeParts,
    HostCount, IssueQuery, IssueRow, ListPage, Narrowing, NewHost, NewIssue, PageQuery,
    REWRITE_FILTER_ALL, REWRITE_FILTER_ORIGINAL, REWRITE_FILTER_REWRITTEN, ScopeAuditRow,
    ScopeFilter, SearchView, SiteMap, SiteMapNode, SiteMapQuery, StoredEvent, StreamTranscript,
    TagsOrHosts, Traffic, TrafficOptions, TranscriptMessage, Version, read_transcript,
    severity_rank, validate_proxy_url, validate_upstream_url,
};
pub use store::{MAX_BLOB_READ, MAX_DECODED_TOTAL, clamp_range, clip_bytes, truncate_utf8};
pub use wg_upstream::{
    WireGuardClientConfig, WireGuardUpstreamStatus, valid_wireguard_upstream_name,
};
pub use ws_client::{WsOpenRequest, WsOpened};
pub use ws_live::{LiveWebSocket, WsPageQuery, WsRow, WsSendError};
pub use ws_replay::{
    DEFAULT_WS_IDLE_MS, MAX_WS_IDLE_MS, MAX_WS_REPLAY_MESSAGES, MAX_WS_REPLAY_RECEIVED,
    WsReplayMessage, WsReplayRequest, WsReplayResult,
};

/// Values of `exchanges.origin`: where a recorded exchange came from.
pub mod origin {
    /// Proxied client traffic (the default).
    pub const PROXY: &str = "proxy";
    /// An operator or agent replay (Repeater).
    pub const REPEATER: &str = "repeater";
    /// An intruder attack request.
    pub const INTRUDER: &str = "intruder";
    /// An authorization-matrix probe.
    pub const AUTHZ: &str = "authz";
    /// A sequencer sample request.
    pub const SEQUENCER: &str = "sequencer";
    /// An active scan probe.
    pub const SCANNER: &str = "scanner";
    /// A crawler fetch (part of the site map, unlike probes).
    pub const SPIDER: &str = "spider";
    /// A persona refresh (login) macro.
    pub const MACRO: &str = "macro";
    /// An imported HAR or archive entry.
    pub const IMPORT: &str = "import";
    /// An exchange recorded by an embedder API call.
    pub const API: &str = "api";
    /// A DNS query answered in DNS mode.
    pub const DNS: &str = "dns";
}

/// Parses a boolean flag the way the embedder's env readers do: `1`/`true`/`on`/`yes` and
/// `0`/`false`/`off`/`no` (trimmed, case-insensitive). Anything else, including an empty
/// string, is `None`.
pub fn parse_bool_flag(s: &str) -> Option<bool> {
    match s.trim().to_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod regex_tests {
    use std::sync::LazyLock;

    #[test]
    fn parse_bool_flag_accepts_env_spellings() {
        for t in ["1", "true", " ON ", "Yes"] {
            assert_eq!(crate::parse_bool_flag(t), Some(true), "{t:?}");
        }
        for f in ["0", "false", "off", "NO"] {
            assert_eq!(crate::parse_bool_flag(f), Some(false), "{f:?}");
        }
        assert_eq!(crate::parse_bool_flag(""), None);
        assert_eq!(crate::parse_bool_flag("maybe"), None);
    }

    #[test]
    fn literal_regexes_compile() {
        LazyLock::force(&crate::store::BLOB_REF_RE);
    }
}

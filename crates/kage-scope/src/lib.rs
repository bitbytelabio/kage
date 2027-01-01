//! Target scope primitives for kage embedders: normalized targets ([`Target`]), reserved
//! addresses, `host:port` parsing, the DNS [`Resolver`] with its [`ResolveCache`], the names in
//! DNS messages ([`dns_name`]), and the [`ScopeGate`] trait through which an embedder's policy
//! routes every connection.

#![forbid(unsafe_code)]

mod addr;
pub mod dns_name;
mod gate;
mod ip;
mod reserved;
mod resolve;
mod rules;
mod target;

pub use addr::{
    AddrError, AddrProblem, TargetAddrError, addr_target, addr_target_udp, join_host_port,
    split_host_port, url_target,
};
pub use futures_util::future::BoxFuture;
pub use gate::{BoxError, GateError, Route, ScopeGate};
pub use reserved::{
    DialPolicy, ReservedAddress, canonical_ip, is_dial_blocked, is_forbidden_exemption_addr,
    is_metadata_addr, is_non_public_addr, validate_exemption_host, voids_exemption,
};
pub use resolve::{
    DnsError, LookupError, RESOLVE_CACHE_TTL, RESOLVE_TIMEOUT, Resolution, ResolveCache, Resolver,
    SystemResolver, lookup_host, resolve_route, subset,
};
pub use rules::{HostVerdict, RuleError, ScopeCheck, ScopeFile, ScopeRules};
pub use target::{
    TARGET_CIDR, TARGET_DOMAIN, TARGET_IP, Target, format_netip_addr, normalize_host,
    normalize_target, parse_ipv4_forms, parse_netip_addr, parse_netip_prefix_masked, unmap_ip,
    valid_hostname,
};

//! The scope *view*: `scope.toml` include/exclude rules deciding what agent views show. It
//! never gates egress (that is [`crate::ScopeGate`]'s job, for embedders).
//!
//! ```toml
//! include = ["*.target.com", "api.target.io:443", "10.20.0.0/16", "https://app.target.com/api/"]
//! exclude = ["*.cdn.target.com", "https://app.target.com/logout"]   # exclude wins
//! locked = false                                                    # true refuses edits
//! ```
//!
//! Rule forms: an exact host, `*.suffix` (subdomains of `suffix`, not `suffix` itself), a
//! CIDR, any of those with `:port`, or a URL `scheme://host[:port][/path-prefix]`.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::target::{parse_netip_addr, parse_netip_prefix_masked, unmap_ip};

/// The on-disk `scope.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeFile {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Refuse edits (operator lock).
    #[serde(default)]
    pub locked: bool,
    /// Enforce the scope on agent egress: sends, jobs and macros to out-of-scope targets, or to
    /// names resolving to non-public addresses outside the scope, are refused. The view stays
    /// as is. The capture proxy stays transparent (`docs/decisions.md` DR-1): proxied client
    /// traffic is never gated; agent entry points into the proxy are checked at the call site.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enforce: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostPat {
    Exact(String),
    /// Subdomains of the suffix.
    Wildcard(String),
    Cidr(IpAddr, u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    raw: String,
    host: HostPat,
    port: Option<u16>,
    scheme: Option<String>,
    path: Option<String>,
}

/// An unparsable rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid scope rule {rule:?}: {reason}")]
pub struct RuleError {
    pub rule: String,
    pub reason: &'static str,
}

/// How a host relates to the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostVerdict {
    /// Every URL of the host is in scope.
    In,
    /// No URL of the host is in scope.
    Out,
    /// Port, scheme or path rules touch the host: decide per URL ([`ScopeRules::url_in`]).
    Mixed,
}

impl HostVerdict {
    /// `1` in, `0` out, `2` mixed (the `scope_hosts.verdict` column).
    pub fn code(self) -> i64 {
        match self {
            HostVerdict::In => 1,
            HostVerdict::Out => 0,
            HostVerdict::Mixed => 2,
        }
    }
}

/// Compiled scope rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeRules {
    include: Vec<Rule>,
    exclude: Vec<Rule>,
}

/// Why a URL is in or out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeCheck {
    pub url: String,
    pub in_scope: bool,
    /// No include rules: nothing is hidden.
    pub unset: bool,
    pub include: Option<String>,
    pub exclude: Option<String>,
}

/// `h` without whitespace, IPv6 brackets and trailing dots.
fn trim_host(h: &str) -> &str {
    h.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
}

/// Canonical ASCII form of a trimmed host: ASCII lowercased; non-ASCII through IDNA (UTS #46,
/// as `target::normalize_host`) to punycode. `None` when not valid IDNA.
fn ascii_host(h: &str) -> Option<String> {
    if h.is_ascii() {
        return Some(h.to_ascii_lowercase());
    }
    let a = idna::domain_to_ascii(h).ok()?;
    // `。` maps to a trailing `.`.
    Some(a.trim_end_matches('.').to_owned())
}

/// Host as compared against rules; invalid IDNA falls back to Unicode lowercase (matching no
/// exact rule).
fn norm_host(h: &str) -> String {
    let t = trim_host(h);
    ascii_host(t).unwrap_or_else(|| t.to_lowercase())
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// `ws`/`wss` compare as `http`/`https`.
fn scheme_class(s: &str) -> &str {
    match s {
        "ws" => "http",
        "wss" => "https",
        other => other,
    }
}

/// Splits `host[:port]` (with `[v6]:port`).
fn split_authority(a: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = a.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?.parse().ok()?;
        return Some((host, Some(port)));
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h, Some(p.parse().ok()?))),
        Some(_) => Some((a, None)), // bare IPv6
        None => Some((a, None)),
    }
}

/// End of the authority in `rest` (after `scheme://`): the first `/`, `?` or `#`, and for
/// special schemes also `\` (WHATWG treats it as a path separator).
fn authority_end(scheme: &str, rest: &str) -> usize {
    let special = matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp");
    let end = if special {
        rest.find(['/', '\\', '?', '#'])
    } else {
        rest.find(['/', '?', '#'])
    };
    end.unwrap_or(rest.len())
}

fn parse_host_pat(h: &str, raw: &str) -> Result<HostPat, RuleError> {
    let err = |reason| RuleError {
        rule: raw.to_owned(),
        reason,
    };
    let h = trim_host(h);
    if h.is_empty() {
        return Err(err("empty host"));
    }
    if h.contains('/') {
        let h = h.to_ascii_lowercase();
        let masked = parse_netip_prefix_masked(&h).ok_or_else(|| err("bad CIDR"))?;
        let (a, b) = masked.split_once('/').ok_or_else(|| err("bad CIDR"))?;
        let ip: IpAddr = a.parse().map_err(|_| err("bad CIDR"))?;
        let bits: u8 = b.parse().map_err(|_| err("bad CIDR"))?;
        // `::ffff:a.b.c.d/N` with N >= 96 is the IPv4 net `a.b.c.d/(N-96)`.
        if let IpAddr::V6(v6) = ip
            && bits >= 96
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            return Ok(HostPat::Cidr(IpAddr::V4(v4), bits - 96));
        }
        return Ok(HostPat::Cidr(ip, bits));
    }
    if let Some(suffix) = h.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            return Err(err("bad wildcard"));
        }
        let suffix = ascii_host(suffix).ok_or_else(|| err("invalid IDNA host"))?;
        if suffix.is_empty() {
            return Err(err("bad wildcard"));
        }
        return Ok(HostPat::Wildcard(suffix));
    }
    if h.contains('*') {
        return Err(err("only a leading `*.` wildcard is supported"));
    }
    let h = ascii_host(h).ok_or_else(|| err("invalid IDNA host"))?;
    if h.is_empty() {
        return Err(err("empty host"));
    }
    // IP literals compare as addresses, so `::ffff:10.0.0.5` matches `10.0.0.5`.
    if let Some(ip) = parse_netip_addr(&h) {
        let ip = unmap_ip(ip);
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        return Ok(HostPat::Cidr(ip, bits));
    }
    Ok(HostPat::Exact(h))
}

fn parse_rule(raw: &str) -> Result<Rule, RuleError> {
    let r = raw.trim();
    let err = |reason| RuleError {
        rule: raw.to_owned(),
        reason,
    };
    if let Some((scheme, rest)) = r.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        let end = authority_end(&scheme, rest);
        let authority = &rest[..end];
        let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
        let path = rest[end..].split(['?', '#']).next().unwrap_or("");
        let (host, port) = split_authority(authority).ok_or_else(|| err("bad host:port"))?;
        let host = parse_host_pat(host, raw)?;
        let port = port.or_else(|| default_port(&scheme));
        let path = (!path.is_empty() && path != "/").then(|| path.to_owned());
        return Ok(Rule {
            raw: r.to_owned(),
            host,
            port,
            scheme: Some(scheme_class(&scheme).to_owned()),
            path,
        });
    }
    if let Some((addr, rest)) = r.split_once('/') {
        // `CIDR[:port]`, e.g. `10.0.0.0/8:443`.
        let (net, port) = match rest.split_once(':') {
            Some((bits, p)) => (
                format!("{addr}/{bits}"),
                Some(p.parse().map_err(|_| err("bad port"))?),
            ),
            None => (r.to_owned(), None),
        };
        return Ok(Rule {
            raw: r.to_owned(),
            host: parse_host_pat(&net, raw)?,
            port,
            scheme: None,
            path: None,
        });
    }
    let (host, port) = split_authority(r).ok_or_else(|| err("bad host:port"))?;
    Ok(Rule {
        raw: r.to_owned(),
        host: parse_host_pat(host, raw)?,
        port,
        scheme: None,
        path: None,
    })
}

fn cidr_contains(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, unmap_ip(ip)) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

impl HostPat {
    fn matches(&self, host: &str) -> bool {
        match self {
            HostPat::Exact(h) => h == host,
            HostPat::Wildcard(s) => {
                host.len() > s.len() + 1
                    && host.ends_with(s.as_str())
                    && host.as_bytes()[host.len() - s.len() - 1] == b'.'
            }
            HostPat::Cidr(net, bits) => {
                parse_netip_addr(host).is_some_and(|ip| cidr_contains(*net, *bits, ip))
            }
        }
    }
}

impl Rule {
    fn host_only(&self) -> bool {
        self.port.is_none() && self.scheme.is_none() && self.path.is_none()
    }

    fn matches_url(&self, u: &UrlParts<'_>) -> bool {
        self.host.matches(&u.host)
            && self.port.is_none_or(|p| Some(p) == u.port)
            && self
                .scheme
                .as_deref()
                .is_none_or(|s| s == scheme_class(&u.scheme))
            && self.path.as_deref().is_none_or(|p| u.path.starts_with(p))
    }
}

struct UrlParts<'a> {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: &'a str,
}

fn split_url(url: &str) -> Option<UrlParts<'_>> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let end = authority_end(&scheme, rest);
    let authority = &rest[..end];
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let (host, port) = split_authority(authority)?;
    let path = &rest[end..];
    let path = if path.is_empty() || !path.starts_with('/') {
        "/"
    } else {
        path
    };
    Some(UrlParts {
        port: port.or_else(|| default_port(&scheme)),
        scheme,
        host: norm_host(host),
        path,
    })
}

impl ScopeRules {
    /// Compiles `file`; every invalid rule is reported.
    pub fn parse(file: &ScopeFile) -> Result<Self, Vec<RuleError>> {
        let mut errs = Vec::new();
        let mut compile = |list: &[String]| {
            list.iter()
                .filter(|r| !r.trim().is_empty())
                .filter_map(|r| parse_rule(r).map_err(|e| errs.push(e)).ok())
                .collect::<Vec<_>>()
        };
        let include = compile(&file.include);
        let exclude = compile(&file.exclude);
        if errs.is_empty() {
            Ok(Self { include, exclude })
        } else {
            Err(errs)
        }
    }

    /// Validates one rule.
    pub fn validate(rule: &str) -> Result<(), RuleError> {
        parse_rule(rule).map(|_| ())
    }

    /// Whether any include rule exists; without one nothing is hidden.
    pub fn has_includes(&self) -> bool {
        !self.include.is_empty()
    }

    /// How `host` relates to the rules.
    pub fn host_verdict(&self, host: &str) -> HostVerdict {
        // Without includes nothing is hidden (as [`ScopeCheck::unset`]).
        if !self.has_includes() {
            return HostVerdict::In;
        }
        let host = norm_host(host);
        if self
            .exclude
            .iter()
            .any(|r| r.host_only() && r.host.matches(&host))
        {
            return HostVerdict::Out;
        }
        if !self.include.iter().any(|r| r.host.matches(&host)) {
            return HostVerdict::Out;
        }
        let mixed = self
            .include
            .iter()
            .chain(&self.exclude)
            .any(|r| !r.host_only() && r.host.matches(&host));
        if mixed {
            HostVerdict::Mixed
        } else {
            HostVerdict::In
        }
    }

    /// Whether a connection to `host:port` may carry in-scope traffic: some include rule
    /// matches the host and port (scheme and path ignored), and no host-wide exclude (one
    /// without scheme or path) matches. Path excludes are decided per URL by [`Self::url_in`].
    pub fn authority_in(&self, host: &str, port: u16) -> bool {
        let host = norm_host(host);
        let hit = |r: &Rule| r.host.matches(&host) && r.port.is_none_or(|p| p == port);
        self.has_includes()
            && self.include.iter().any(hit)
            && !self
                .exclude
                .iter()
                .any(|r| r.scheme.is_none() && r.path.is_none() && hit(r))
    }

    /// Whether a connection target matches: a URL is checked as [`Self::url_in`]; a
    /// `host[:port]` (bare IPv6 allowed) matches when it is in scope as `https` or `http`.
    pub fn target_in(&self, target: &str) -> bool {
        if target.contains("://") {
            return self.url_in(target);
        }
        let auth = if target.parse::<Ipv6Addr>().is_ok() {
            format!("[{target}]")
        } else {
            target.to_owned()
        };
        ["https", "http"]
            .iter()
            .any(|s| self.url_in(&format!("{s}://{auth}/")))
    }

    /// Whether `url` is in scope: an include matches and no exclude does.
    pub fn url_in(&self, url: &str) -> bool {
        self.check(url).in_scope
    }

    /// Explains the verdict for `url` (a URL, or a bare host checked as `https://host/`).
    pub fn check(&self, url: &str) -> ScopeCheck {
        let full = if url.contains("://") {
            url.to_owned()
        } else {
            format!("https://{url}/")
        };
        let mut out = ScopeCheck {
            url: full.clone(),
            in_scope: false,
            unset: !self.has_includes(),
            include: None,
            exclude: None,
        };
        let Some(u) = split_url(&full) else {
            return out;
        };
        out.exclude = self
            .exclude
            .iter()
            .find(|r| r.matches_url(&u))
            .map(|r| r.raw.clone());
        out.include = self
            .include
            .iter()
            .find(|r| r.matches_url(&u))
            .map(|r| r.raw.clone());
        out.in_scope = out.exclude.is_none() && out.include.is_some();
        out
    }
}

impl fmt::Display for ScopeRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inc: Vec<&str> = self.include.iter().map(|r| r.raw.as_str()).collect();
        let exc: Vec<&str> = self.exclude.iter().map(|r| r.raw.as_str()).collect();
        write!(f, "include={inc:?} exclude={exc:?}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> ScopeRules {
        ScopeRules::parse(&ScopeFile {
            include: vec![
                "*.target.com".into(),
                "api.target.io:443".into(),
                "10.20.0.0/16".into(),
                "https://app.target.com/api/".into(),
            ],
            exclude: vec![
                "*.cdn.target.com".into(),
                "https://app.target.com/logout".into(),
            ],
            locked: false,
            enforce: false,
        })
        .unwrap()
    }

    #[test]
    fn host_verdicts() {
        let r = rules();
        assert_eq!(r.host_verdict("www.target.com"), HostVerdict::In);
        assert_eq!(r.host_verdict("target.com"), HostVerdict::Out);
        assert_eq!(r.host_verdict("img.cdn.target.com"), HostVerdict::Out);
        assert_eq!(r.host_verdict("app.target.com"), HostVerdict::Mixed);
        assert_eq!(r.host_verdict("api.target.io"), HostVerdict::Mixed);
        assert_eq!(r.host_verdict("10.20.3.4"), HostVerdict::In);
        assert_eq!(r.host_verdict("10.21.3.4"), HostVerdict::Out);
        assert_eq!(r.host_verdict("evil.com"), HostVerdict::Out);
    }

    #[test]
    fn urls() {
        let r = rules();
        assert!(r.url_in("https://app.target.com/api/users"));
        assert!(r.url_in("https://app.target.com/"));
        assert!(!r.url_in("https://app.target.com/logout?x=1"));
        assert!(r.url_in("https://api.target.io/v1"));
        assert!(r.url_in("wss://api.target.io:443/v1"));
        assert!(!r.url_in("http://api.target.io/v1"));
        assert!(!r.url_in("https://x.cdn.target.com/a.js"));
        assert!(!r.url_in("https://evil.com/?q=.target.com"));
        let c = r.check("https://app.target.com/logout");
        assert_eq!(c.exclude.as_deref(), Some("https://app.target.com/logout"));
    }

    #[test]
    fn errors_and_unset() {
        assert!(ScopeRules::validate("a*b.com").is_err());
        assert!(ScopeRules::validate("10.0.0.0/99").is_err());
        let empty = ScopeRules::default();
        assert!(!empty.has_includes());
        assert!(empty.check("a.com").unset);
    }

    fn scope(include: &[&str], exclude: &[&str]) -> ScopeRules {
        ScopeRules::parse(&ScopeFile {
            include: include.iter().map(|s| (*s).to_owned()).collect(),
            exclude: exclude.iter().map(|s| (*s).to_owned()).collect(),
            locked: false,
            enforce: false,
        })
        .unwrap()
    }

    #[test]
    fn idn_rules_match_punycode_urls() {
        let r = scope(&["*.de"], &["münchen.de"]);
        for url in [
            "https://xn--mnchen-3ya.de/",
            "https://münchen.de/",
            "https://MÜNCHEN.DE./",
        ] {
            assert!(!r.url_in(url), "{url}");
        }
        assert!(r.url_in("https://berlin.de/"));
        let r = scope(&["münchen.de"], &[]);
        assert!(r.url_in("https://xn--mnchen-3ya.de/x"));
        assert_eq!(r.host_verdict("xn--mnchen-3ya.de"), HostVerdict::In);
        let r = scope(&["*.bücher.example"], &[]);
        assert!(r.url_in("https://www.xn--bcher-kva.example/"));
    }

    #[test]
    fn invalid_idna_rule_is_rejected() {
        let e = ScopeRules::validate("bad\u{FFFD}.com").expect_err("invalid IDNA");
        assert_eq!(e.reason, "invalid IDNA host");
        assert!(ScopeRules::validate("*.bad\u{FFFD}.com").is_err());
    }

    #[test]
    fn backslash_ends_the_authority() {
        let r = rules();
        assert!(!r.url_in("https://evil.com\\@app.target.com/api/x"));
    }

    #[test]
    fn mapped_ip_literals_match_v4_rules() {
        let r = scope(&["10.20.0.0/16"], &["10.20.0.5"]);
        assert!(!r.url_in("http://[::ffff:10.20.0.5]/"));
        assert!(r.url_in("http://[::ffff:10.20.0.6]/"));
        let r = scope(&["::ffff:10.0.0.0/104"], &[]);
        assert!(r.url_in("http://10.1.2.3/"));
    }

    #[test]
    fn cidr_with_port() {
        assert!(ScopeRules::validate("10.0.0.0/8:443").is_ok());
        assert!(ScopeRules::validate("10.0.0.0/8:x").is_err());
        let r = scope(&["10.0.0.0/8:443"], &[]);
        assert!(r.url_in("https://10.1.1.1/"));
        assert!(!r.url_in("http://10.1.1.1/"));
    }

    #[test]
    fn exclude_only_hides_nothing() {
        let r = scope(&[], &["a.com"]);
        assert_eq!(r.host_verdict("a.com"), HostVerdict::In);
    }

    #[test]
    fn authority_ignores_path_rules() {
        let r = scope(&["https://app.t/api/"], &["https://app.t/logout"]);
        assert!(r.authority_in("app.t", 443));
        assert!(!r.authority_in("app.t", 80));
        assert!(!r.url_in("https://app.t/logout"));
        let r = scope(&["*.t"], &["x.t"]);
        assert!(!r.authority_in("x.t", 443));
        assert!(!ScopeRules::default().authority_in("a.com", 443));
    }

    #[test]
    fn out_of_scope_host_with_scoped_exclude_is_out() {
        let r = scope(
            &["app.target.com"],
            &[
                "https://other.com/logout",
                "other2.com:8443",
                "http://other3.com",
            ],
        );
        assert_eq!(r.host_verdict("other.com"), HostVerdict::Out);
        assert_eq!(r.host_verdict("other2.com"), HostVerdict::Out);
        assert_eq!(r.host_verdict("other3.com"), HostVerdict::Out);
        assert_eq!(r.host_verdict("app.target.com"), HostVerdict::In);

        let r = scope(
            &["app.target.com"],
            &["https://app.target.com/logout", "https://other.com/logout"],
        );
        assert_eq!(r.host_verdict("app.target.com"), HostVerdict::Mixed);
        assert_eq!(r.host_verdict("other.com"), HostVerdict::Out);

        let r = scope(
            &["https://app.target.com/api/"],
            &["https://other.com/logout"],
        );
        assert_eq!(r.host_verdict("app.target.com"), HostVerdict::Mixed);
        assert_eq!(r.host_verdict("other.com"), HostVerdict::Out);
    }

    #[test]
    fn connection_targets() {
        let r = scope(&["[2001:db8::1]:8443"], &[]);
        assert!(r.target_in("[2001:db8::1]:8443"));
        assert!(!r.target_in("[2001:db8::1]:443"));
        let r = scope(&["2001:db8::1"], &[]);
        assert!(r.target_in("2001:db8::1"));
    }
}

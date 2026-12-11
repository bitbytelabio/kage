//! Opt-in agent egress enforcement (`scope.enforce`, or the session setting
//! `scope.enforce=on|off`): agent sends, jobs and macros to targets outside the scope view, or
//! to names that resolve to non-public addresses (cloud metadata, loopback, RFC 1918…) the
//! scope does not include, are refused before any connection.
//!
//! The capture proxy stays transparent (DR-1 in `docs/decisions.md`): proxied client traffic is
//! never gated. Agent entry points that reach the proxy (`browser.open`, `icpt.fwd` URL edits,
//! `rewrite.add` targets, `ws.send`) call [`check`] / [`check_url`] at the call site, and
//! operator infrastructure (the OAST server, fumi, 2Captcha) is resolved once, vetted and
//! pinned by [`infra_pin`] (DR-2).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use kage_scope::{BoxFuture, GateError, Route, ScopeGate, ScopeRules};
use kage_script::CallError;

use crate::daemon::{Cx, Daemon};
use crate::sessions::Session;

/// Whether `s`'s agent egress is enforced: its `scope.enforce` setting, else scope.toml.
pub(crate) fn enforced(d: &Daemon, s: &Session) -> bool {
    let f = d.scope.file();
    match s.setting("scope.enforce").as_deref() {
        Some("on" | "true" | "1") => true,
        // A locked scope.toml with enforcement on cannot be turned off per session.
        Some("off" | "false" | "0") if !(f.locked && f.enforce) => false,
        _ => f.enforce,
    }
}

fn blocked(msg: String) -> CallError {
    CallError::new("scope_blocked", msg, kage_rpc::exit::DAEMON).with_hint(
        "add the target to the scope (kage scope add HOST) or turn enforcement off for this session (kage session set scope.enforce=off)",
    )
}

/// How long a name may take to resolve before the check fails closed.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

const NO_INCLUDES: &str = "scope enforcement is on but the scope has no include rules";

/// Whether a connection to `host:port` (no scheme; IPv6 bare or bracketed) may carry in-scope
/// traffic. Path rules are left to the URL check.
fn authority_ok(rules: &ScopeRules, host: &str, port: u16) -> bool {
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    rules.authority_in(bare, port)
}

/// Resolves `host` (an IP literal is taken as is), failing closed after [`RESOLVE_TIMEOUT`].
async fn resolve(host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let addrs = tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((bare, port)))
        .await
        .map_err(|_| format!("resolve {bare}: timed out"))?
        .map_err(|e| format!("resolve {bare}: {e}"))?;
    Ok(addrs.map(|a| a.ip()).collect())
}

/// The addresses `host:port` may be dialed at: refused when out of scope, or when it resolves to
/// a non-public address the scope does not include.
async fn allowed(rules: &ScopeRules, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
    if !rules.has_includes() {
        return Err(NO_INCLUDES.to_owned());
    }
    if !authority_ok(rules, host, port) {
        return Err(format!("{host}:{port} is out of scope"));
    }
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    let addrs = resolve(host, port).await?;
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(addrs);
    }
    let mut out = Vec::with_capacity(addrs.len());
    for ip in addrs {
        if kage_scope::is_non_public_addr(Some(ip)) && !authority_ok(rules, &ip.to_string(), port) {
            return Err(format!(
                "{bare} resolves to {ip}, a non-public address outside the scope"
            ));
        }
        out.push(ip);
    }
    if out.is_empty() {
        return Err(format!("{bare} has no address"));
    }
    Ok(out)
}

/// Refuses an agent send to `url` when the session's egress is enforced and the target is not
/// allowed.
pub(crate) async fn check(cx: &Cx, url: &str) -> Result<(), CallError> {
    if !enforced(&cx.d, &cx.s) {
        return Ok(());
    }
    let u = url::Url::parse(url).map_err(|e| CallError::usage(format!("url {url:?}: {e}")))?;
    let rules = cx.d.scope.rules();
    if !rules.has_includes() {
        return Err(blocked(NO_INCLUDES.to_owned()));
    }
    // The WHATWG-normalised form, so the scope sees what the client will send.
    if !rules.url_in(u.as_str()) {
        return Err(blocked(format!("{u} is out of scope")));
    }
    let (host, port) = host_port(&u);
    allowed(&rules, &host, port)
        .await
        .map(drop)
        .map_err(blocked)
}

fn host_port(u: &url::Url) -> (String, u16) {
    let host = u.host_str().unwrap_or_default().to_owned();
    (host, u.port_or_known_default().unwrap_or(443))
}

/// The scope rules when `cx`'s egress is enforced.
pub(crate) fn enforced_rules(cx: &Cx) -> Option<ScopeRules> {
    enforced(&cx.d, &cx.s).then(|| cx.d.scope.rules())
}

/// The scope rules for background work with no session: scope.toml's `enforce`.
pub(crate) fn background_rules(d: &Daemon) -> Option<ScopeRules> {
    d.scope.file().enforce.then(|| d.scope.rules())
}

/// Infrastructure resolved once: the host and the only addresses it may be dialed at.
pub(crate) struct InfraPin {
    pub host: String,
    pub addrs: Vec<SocketAddr>,
}

/// Checks already-resolved infrastructure addresses (no DNS): a non-public address the scope
/// does not include is refused.
pub(crate) fn infra_addrs_ok(
    rules: &ScopeRules,
    host: &str,
    addrs: &[SocketAddr],
) -> Result<(), CallError> {
    for a in addrs {
        if kage_scope::is_non_public_addr(Some(a.ip()))
            && !authority_ok(rules, &a.ip().to_string(), a.port())
        {
            return Err(blocked(format!(
                "{host} resolves to {}, a non-public address outside the scope",
                a.ip()
            )));
        }
    }
    Ok(())
}

/// Resolves operator infrastructure `url` once (always) and, with `rules`, vets the addresses
/// (DR-2: it need not be in scope, but may not reach a non-public address outside it). The
/// caller must dial only the returned addresses.
pub(crate) async fn infra_pin(
    rules: Option<&ScopeRules>,
    url: &str,
) -> Result<InfraPin, CallError> {
    let u = url::Url::parse(url).map_err(|e| CallError::usage(format!("url {url:?}: {e}")))?;
    let (host, port) = host_port(&u);
    let fail = |e: String| {
        if rules.is_some() {
            blocked(e)
        } else {
            CallError::runtime(e)
        }
    };
    let ips = resolve(&host, port).await.map_err(fail)?;
    if ips.is_empty() {
        return Err(fail(format!("{host} has no address")));
    }
    let addrs: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if let Some(r) = rules {
        infra_addrs_ok(r, &host, &addrs)?;
    }
    Ok(InfraPin {
        host: host.trim_matches(['[', ']']).to_owned(),
        addrs,
    })
}

/// Whether `url` (scheme, host, port and path) is in scope; no DNS.
pub(crate) fn url_rule_ok(rules: &ScopeRules, url: &str) -> Result<(), String> {
    let u = url::Url::parse(url).map_err(|e| format!("url {url:?}: {e}"))?;
    if !rules.has_includes() {
        return Err(NO_INCLUDES.to_owned());
    }
    if !rules.url_in(u.as_str()) {
        return Err(format!("{u} is out of scope"));
    }
    Ok(())
}

/// Refuses `url` (scheme, host, port and path; no DNS) when `cx`'s egress is enforced and the
/// URL is out of scope.
pub(crate) fn check_url(cx: &Cx, url: &str) -> Result<(), CallError> {
    match enforced_rules(cx) {
        Some(r) => url_rule_ok(&r, url).map_err(blocked),
        None => Ok(()),
    }
}

/// Every URL interpretation of one HTTP/1 request head: an absolute-form target plus every
/// distinct `Host` header (or `authority` when none is present), so conflicting `Host` headers
/// cannot smuggle an out-of-scope host while still allowing in-scope Host testing.
fn raw_request_urls_one(scheme: &str, authority: &str, raw: &[u8]) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(&raw[..raw.len().min(64 << 10)]);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let mut parts = lines.next()?.split(' ').filter(|p| !p.is_empty());
    let (_method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if !version.starts_with("HTTP/") {
        return None;
    }
    let hosts: Vec<String> = lines
        .take_while(|l| !l.is_empty())
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("host")
                .then(|| v.trim().to_owned())
        })
        .filter(|h| !h.is_empty())
        .collect();
    let suffix = if target.starts_with('/') { target } else { "/" };
    let mut urls = Vec::new();
    if target.contains("://") {
        urls.push(target.to_owned());
        // Some servers/proxies still route on Host even with an absolute-form target.
        for h in &hosts {
            let path = url::Url::parse(target)
                .ok()
                .map(|u| match u.query() {
                    Some(q) => format!("{}?{q}", u.path()),
                    None => u.path().to_owned(),
                })
                .unwrap_or_else(|| "/".to_owned());
            let alt = format!("{scheme}://{h}{path}");
            if !urls.contains(&alt) {
                urls.push(alt);
            }
        }
        return Some(urls);
    }
    if hosts.is_empty() {
        urls.push(format!("{scheme}://{authority}{suffix}"));
    } else {
        for h in hosts {
            let u = format!("{scheme}://{h}{suffix}");
            if !urls.contains(&u) {
                urls.push(u);
            }
        }
    }
    Some(urls)
}

/// The first URL an HTTP/1 request means (convenience wrapper over [`raw_request_urls_one`]).
#[cfg(test)]
pub(crate) fn raw_request_url(scheme: &str, authority: &str, raw: &[u8]) -> Option<String> {
    raw_request_urls_one(scheme, authority, raw)
        .and_then(|mut v| (!v.is_empty()).then(|| v.remove(0)))
}

/// Most requests one raw send is checked for.
const MAX_PIPELINED: usize = 64;

/// Candidate header-end byte offsets (just after the blank line) in `raw`: recognizes both
/// `\r\n\r\n` and bare-LF `\n\n` (plus mixed `\r\n\n` / `\n\r\n`) so bare-LF pipelined requests
/// are framed and checked under every server interpretation.
fn header_ends(raw: &[u8]) -> Vec<usize> {
    let mut ends = Vec::new();
    // Strict CRLF terminator.
    if let Some(i) = memchr::memmem::find(raw, b"\r\n\r\n") {
        ends.push(i + 4);
    }
    // First blank line allowing bare LF or mixed CRLF/LF.
    let mut i = 0;
    while i < raw.len() {
        if let Some(nl) = memchr::memchr(b'\n', &raw[i..]) {
            let next = i + nl + 1;
            if next < raw.len() {
                if raw[next] == b'\n' {
                    ends.push(next + 1);
                    break;
                }
                if raw[next] == b'\r' && raw.get(next + 1) == Some(&b'\n') {
                    ends.push(next + 2);
                    break;
                }
            }
            i = next;
        } else {
            break;
        }
    }
    ends.sort_unstable();
    ends.dedup();
    ends
}

/// The URL of every request in `raw`, pipelined ones included. Messages are framed by
/// `Content-Length` and chunked `Transfer-Encoding` (following both when both are present, and
/// both CRLF and bare-LF delimiters). `None` when a request has no HTTP/1 request line, its
/// framing cannot be followed, or there are more than [`MAX_PIPELINED`].
pub(crate) fn raw_request_urls(scheme: &str, authority: &str, raw: &[u8]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut count = 0usize;
    walk_requests(scheme, authority, raw, &mut out, &mut count)?;
    Some(out)
}

fn walk_requests(
    scheme: &str,
    authority: &str,
    raw: &[u8],
    out: &mut Vec<String>,
    count: &mut usize,
) -> Option<()> {
    let start = raw
        .iter()
        .position(|b| !matches!(b, b'\r' | b'\n'))
        .unwrap_or(raw.len());
    let rest = &raw[start..];
    if rest.is_empty() {
        return Some(());
    }
    if *count >= MAX_PIPELINED {
        return None;
    }
    *count += 1;
    for u in raw_request_urls_one(scheme, authority, rest)? {
        if !out.contains(&u) {
            out.push(u);
        }
    }
    // An unfinished head or body has nothing after it.
    let head_ends = header_ends(rest);
    if head_ends.is_empty() {
        return Some(());
    }
    for head_end in head_ends {
        let head = String::from_utf8_lossy(&rest[..head_end]);
        let field = |name: &str| -> Vec<String> {
            head.split('\n')
                .map(|l| l.trim_end_matches('\r'))
                .skip(1)
                .take_while(|l| !l.is_empty())
                .filter_map(|l| l.split_once(':'))
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim().to_ascii_lowercase())
                .collect()
        };
        let body = &rest[head_end..];
        let mut ends: Vec<usize> = Vec::new();
        let te = field("transfer-encoding");
        if !te.is_empty() {
            if !te.iter().any(|v| v.contains("chunked")) {
                return None;
            }
            if let Some(end) = chunked_end(body)? {
                ends.push(end);
            }
        }
        let cl = field("content-length");
        if let Some(first) = cl.first() {
            if cl.iter().any(|v| v != first) {
                return None;
            }
            let n: usize = first.parse().ok()?;
            if n <= body.len() {
                ends.push(n);
            }
        } else if te.is_empty() {
            ends.push(0);
        }
        ends.dedup();
        for e in ends {
            walk_requests(scheme, authority, &body[e..], out, count)?;
        }
    }
    Some(())
}

/// Finds the next line ending (`\r\n` or bare `\n`), returning `(line_end, after_eol)`.
fn next_eol(b: &[u8]) -> Option<(usize, usize)> {
    let lf = memchr::memchr(b'\n', b)?;
    if lf > 0 && b[lf - 1] == b'\r' {
        Some((lf - 1, lf + 1))
    } else {
        Some((lf, lf + 1))
    }
}

/// Where a chunked body ends: `Some(None)` when it is unfinished, `None` when malformed.
/// Accepts both `\r\n` and bare `\n` delimiters so bare-LF chunked smuggling is framed too.
fn chunked_end(body: &[u8]) -> Option<Option<usize>> {
    let mut at = 0;
    loop {
        let Some((line_end, after)) = next_eol(&body[at..]) else {
            return Some(None);
        };
        let line = std::str::from_utf8(&body[at..at + line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        at += after;
        if size == 0 {
            // Trailers up to the empty line (`\r\n` or `\n`).
            loop {
                let Some((t_end, t_after)) = next_eol(&body[at..]) else {
                    return Some(None);
                };
                at += t_after;
                if t_end == 0 {
                    return Some(Some(at));
                }
            }
        }
        at = at.checked_add(size)?;
        if at >= body.len() {
            return Some(None);
        }
        let eol_len = if body[at..].starts_with(b"\r\n") {
            2
        } else if body[at..].starts_with(b"\n") {
            1
        } else {
            return None;
        };
        at = at.checked_add(eol_len)?;
        if at > body.len() {
            return Some(None);
        }
    }
}

/// A dial gate for jobs of an enforced session: every connection is checked and pinned to the
/// allowed addresses (no re-resolution between check and dial).
pub(crate) struct EgressGate {
    rules: ScopeRules,
}

impl EgressGate {
    /// The gate of `cx`'s session, or `None` when its egress is not enforced.
    pub(crate) fn for_session(cx: &Cx) -> Option<Arc<dyn ScopeGate>> {
        enforced(&cx.d, &cx.s).then(|| {
            Arc::new(EgressGate {
                rules: cx.d.scope.rules(),
            }) as Arc<dyn ScopeGate>
        })
    }
}

impl ScopeGate for EgressGate {
    fn route(
        &self,
        _network: String,
        addr: String,
    ) -> BoxFuture<'static, Result<Route, GateError>> {
        let rules = self.rules.clone();
        Box::pin(async move {
            let (host, port) = kage_scope::split_host_port(&addr)
                .map_err(|e| GateError::Other(e.to_string().into()))?;
            let port: u16 = port
                .parse()
                .map_err(|_| GateError::Other(format!("bad port in {addr}").into()))?;
            allowed(&rules, host, port)
                .await
                .map(Route::Pinned)
                .map_err(|message| GateError::Blocked {
                    code: "scope_blocked".to_owned(),
                    message,
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kage_scope::ScopeFile;

    fn rules(include: &[&str]) -> ScopeRules {
        ScopeRules::parse(&ScopeFile {
            include: include.iter().map(|s| (*s).to_owned()).collect(),
            ..ScopeFile::default()
        })
        .unwrap()
    }

    #[tokio::test]
    async fn out_of_scope_and_private_resolutions_are_refused() {
        let r = rules(&["localhost", "*.example.test", "10.9.0.0/16"]);
        assert!(
            allowed(&r, "evil.test", 443)
                .await
                .unwrap_err()
                .contains("out of scope")
        );
        // An in-scope name resolving to loopback (not itself in scope) is refused.
        let err = allowed(&r, "localhost", 80).await.unwrap_err();
        assert!(err.contains("non-public"), "{err}");
        // An in-scope private address literal is allowed.
        assert_eq!(
            allowed(&r, "10.9.1.2", 80).await.unwrap(),
            vec!["10.9.1.2".parse::<IpAddr>().unwrap()]
        );
        assert!(
            allowed(&rules(&[]), "a.example.test", 443).await.is_err(),
            "no include rules fails closed"
        );
        assert!(
            allowed(&r, "169.254.169.254", 80).await.is_err(),
            "metadata IP"
        );
        let with_lo = rules(&["localhost", "127.0.0.0/8", "::1/128"]);
        assert!(
            allowed(&with_lo, "localhost", 80).await.is_ok(),
            "loopback explicitly in scope"
        );
    }

    #[test]
    fn infra_addrs_are_checked_without_dns() {
        let r = rules(&["*.example.test"]);
        let a = |s: &str| vec![s.parse::<SocketAddr>().unwrap()];
        let e = infra_addrs_ok(&r, "h", &a("127.0.0.1:443")).unwrap_err();
        assert!(e.message.contains("non-public"), "{}", e.message);
        assert!(infra_addrs_ok(&r, "h", &a("93.184.216.34:443")).is_ok());
        assert!(infra_addrs_ok(&rules(&["127.0.0.0/8"]), "h", &a("127.0.0.1:80")).is_ok());
    }

    #[test]
    fn raw_request_url_uses_target_and_host() {
        assert_eq!(
            raw_request_url(
                "https",
                "a.test",
                b"GET /admin HTTP/1.1\r\nHost: b.test\r\n\r\n"
            )
            .as_deref(),
            Some("https://b.test/admin")
        );
        assert_eq!(
            raw_request_url("https", "a.test", b"GET /admin HTTP/1.1\r\n\r\n").as_deref(),
            Some("https://a.test/admin")
        );
        assert_eq!(
            raw_request_url("https", "a.test", b"GET http://c.test/x HTTP/1.1\r\n\r\n").as_deref(),
            Some("http://c.test/x")
        );
        assert_eq!(raw_request_url("https", "a.test", b"garbage"), None);
    }

    #[test]
    fn pipelined_raw_requests_are_all_checked() {
        let urls = |raw: &[u8]| raw_request_urls("https", "a.test", raw);
        assert_eq!(
            urls(b"GET /api/x HTTP/1.1\r\nHost: t\r\n\r\nGET /admin HTTP/1.1\r\nHost: t\r\n\r\n"),
            Some(vec![
                "https://t/api/x".to_owned(),
                "https://t/admin".to_owned()
            ])
        );
        // A body is skipped by its length; a chunked one by its chunks.
        assert_eq!(
            urls(b"POST /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nGET /bGET /c HTTP/1.1\r\n\r\n"),
            Some(vec![
                "https://a.test/a".to_owned(),
                "https://a.test/c".to_owned()
            ])
        );
        assert_eq!(
            urls(b"POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /d HTTP/1.1\r\n\r\n"),
            Some(vec!["https://a.test/a".to_owned(), "https://a.test/d".to_owned()])
        );
        // Both framings (smuggling): each reading is checked.
        let both = urls(b"POST /a HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /e HTTP/1.1\r\n\r\n")
            .expect("framed");
        assert!(both.contains(&"https://a.test/e".to_owned()), "{both:?}");
        // Bytes after a request that are not a request: refused.
        assert_eq!(urls(b"GET / HTTP/1.1\r\n\r\ngarbage"), None);
        assert_eq!(
            urls(b"GET / HTTP/1.1\r\n\r\n\r\n").map(|v| v.len()),
            Some(1)
        );
    }

    #[test]
    fn url_rule_checks_scheme_and_path() {
        let r = rules(&["https://127.0.0.1/api/"]);
        assert!(url_rule_ok(&r, "https://127.0.0.1/api/x").is_ok());
        assert!(url_rule_ok(&r, "https://127.0.0.1/admin").is_err());
        assert!(url_rule_ok(&r, "http://127.0.0.1:443/api/x").is_err());
    }

    #[tokio::test]
    async fn url_prefix_includes_allow_their_origin() {
        let r = rules(&["https://127.0.0.1/api/"]);
        assert!(allowed(&r, "127.0.0.1", 443).await.is_ok());
        assert!(allowed(&r, "127.0.0.1", 80).await.is_err());
    }

    #[test]
    fn bare_lf_pipelined_and_duplicate_hosts_are_all_extracted() {
        let urls = |raw: &[u8]| raw_request_urls("https", "a.test", raw);
        let bare =
            urls(b"GET /ok HTTP/1.1\nHost: a.test\n\nGET /admin HTTP/1.1\nHost: evil.test\n\n")
                .expect("bare-lf framed");
        assert!(bare.contains(&"https://a.test/ok".to_owned()), "{bare:?}");
        assert!(
            bare.contains(&"https://evil.test/admin".to_owned()),
            "{bare:?}"
        );
        let dup_host =
            urls(b"GET /x HTTP/1.1\r\nHost: a.test\r\nHost: evil.test\r\n\r\n").expect("dup host");
        assert!(
            dup_host.contains(&"https://a.test/x".to_owned()),
            "{dup_host:?}"
        );
        assert!(
            dup_host.contains(&"https://evil.test/x".to_owned()),
            "{dup_host:?}"
        );
    }
}

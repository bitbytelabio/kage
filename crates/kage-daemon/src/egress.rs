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
//!
//! What counts is where a request goes: the host and port connected to, and its path there. The
//! rest of its bytes (`Host`, framing, requests in a body) is the tester's business and never a
//! reason to refuse it.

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

pub(crate) fn blocked(msg: String) -> CallError {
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

/// The URL of an HTTP/1 request sent to `authority`: the path of its request line on that host,
/// also when the target names another one. `None` when it has no path.
pub(crate) fn raw_request_url(scheme: &str, authority: &str, raw: &[u8]) -> Option<String> {
    let line = raw
        .split(|b| matches!(b, b'\r' | b'\n'))
        .find(|l| !l.is_empty())?;
    let line = String::from_utf8_lossy(line);
    let target = line.split_ascii_whitespace().nth(1)?;
    if target.starts_with('/') {
        return Some(format!("{scheme}://{authority}{target}"));
    }
    let absolute = url::Url::parse(target).ok().filter(url::Url::has_host)?;
    let path = &absolute[url::Position::BeforePath..];
    Some(format!("{scheme}://{authority}{path}"))
}

/// Refuses a request about to go to `authority` whose path there is out of scope.
pub(crate) fn raw_request_ok(
    rules: &ScopeRules,
    scheme: &str,
    authority: &str,
    raw: &[u8],
) -> Result<(), String> {
    raw_request_url(scheme, authority, raw).map_or(Ok(()), |url| url_rule_ok(rules, &url))
}

/// The check of an enforced session's direct sends, on the bytes about to go out (after persona,
/// probe and macro edits). `None` when egress is not enforced.
pub(crate) fn wire_check(cx: &Cx) -> Option<kage_proxy::WireCheck> {
    let rules = enforced_rules(cx)?;
    Some(Arc::new(
        move |scheme: &str, authority: &str, wire: &[u8]| {
            raw_request_ok(&rules, scheme, authority, wire)
        },
    ))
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
    fn a_raw_request_is_judged_by_its_path_on_the_host_it_goes_to() {
        let r = ScopeRules::parse(&ScopeFile {
            include: vec!["in.test".to_owned()],
            exclude: vec!["https://in.test/admin".to_owned()],
            ..ScopeFile::default()
        })
        .unwrap();
        let check = |to: &str, raw: &str| raw_request_ok(&r, "https", to, raw.as_bytes());
        for raw in [
            "GET /a HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            "GET https://evil.test/a HTTP/1.1\r\n\r\n",
            "GET @evil.test/a HTTP/1.1\r\n\r\n",
            "OPTIONS * HTTP/1.1\r\n\r\n",
            "POST /a HTTP/1.1\r\nContent-Length: 99\r\nContent-Length: x\r\n\r\nG",
            "GET / HTTP/1.1\r\n\r\nGET /admin HTTP/1.1\r\n\r\n",
            "garbage",
            "",
        ] {
            assert_eq!(check("in.test", raw), Ok(()), "{raw:?}");
        }
        for raw in [
            "GET /admin HTTP/1.1\r\n\r\n",
            "\r\nGET /a/../admin?x HTTP/1.1\r\n\r\n",
            "GET http://evil.test/admin HTTP/1.1\r\n\r\n",
        ] {
            assert!(check("in.test", raw).is_err(), "{raw:?}");
        }
        assert!(check("evil.test", "GET /a HTTP/1.1\r\nHost: in.test\r\n\r\n").is_err());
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
}

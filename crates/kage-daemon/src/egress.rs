//! Opt-in agent egress enforcement (`scope.enforce`, or the session setting
//! `scope.enforce=on|off`): agent sends, jobs and macros to targets outside the scope view, or
//! to names that resolve to non-public addresses (cloud metadata, loopback, RFC 1918…) the
//! scope does not include, are refused before any connection. Proxied client traffic is never
//! blocked; the scope otherwise stays a view.

use std::net::IpAddr;
use std::sync::Arc;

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

/// Whether `host:port` (no scheme) is in scope for either scheme.
fn target_in(rules: &ScopeRules, host: &str, port: u16) -> bool {
    let h = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    rules.url_in(&format!("https://{h}:{port}/")) || rules.url_in(&format!("http://{h}:{port}/"))
}

/// The addresses `host:port` may be dialed at: refused when out of scope, or when it resolves to
/// a non-public address the scope does not include.
async fn allowed(rules: &ScopeRules, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
    if !rules.has_includes() {
        return Err("scope enforcement is on but the scope has no include rules".to_owned());
    }
    if !target_in(rules, host, port) {
        return Err(format!("{host}:{port} is out of scope"));
    }
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|e| format!("resolve {bare}: {e}"))?
        .map(|a| a.ip())
        .collect();
    let mut out = Vec::with_capacity(addrs.len());
    for ip in addrs {
        if kage_scope::is_non_public_addr(Some(ip)) && !target_in(rules, &ip.to_string(), port) {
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
    let host = u.host_str().unwrap_or_default().to_owned();
    let port = u.port_or_known_default().unwrap_or(443);
    let rules = cx.d.scope.rules();
    allowed(&rules, &host, port)
        .await
        .map(drop)
        .map_err(blocked)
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
}

//! Operator network controls on the capture proxy: which hosts are MITMed (passthrough and
//! intercept-only lists), which upstream proxy each host goes through, upstream TLS
//! (verification, extra CAs, client certificates), invisible proxying and reverse listeners.
//!
//! Host rules use the scope syntax: an exact host, `*.suffix`, a CIDR, any of those with
//! `:port`, or a URL prefix.

use std::net::SocketAddr;
use std::sync::Arc;

use kage_scope::{ScopeFile, ScopeRules};

use crate::error::{Error, Result};
use crate::store::{Traffic, validate_proxy_url};

/// A compiled host list.
#[derive(Debug, Clone)]
pub(crate) struct HostList {
    rules: ScopeRules,
}

impl HostList {
    pub(crate) fn parse(rules: &[String]) -> Result<Option<Self>> {
        let rules: Vec<String> = rules
            .iter()
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .collect();
        if rules.is_empty() {
            return Ok(None);
        }
        let parsed = ScopeRules::parse(&ScopeFile {
            include: rules,
            exclude: Vec::new(),
            locked: false,
            enforce: false,
        })
        .map_err(|errs| {
            Error::NetRule(
                errs.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        })?;
        Ok(Some(Self { rules: parsed }))
    }

    /// Whether `target` (`host:port`, `host`, or an absolute URL) matches.
    pub(crate) fn matches(&self, target: &str) -> bool {
        self.rules.target_in(target)
    }
}

/// One upstream rule: hosts and the proxy they use (`None`: direct).
#[derive(Debug, Clone)]
pub(crate) struct Route {
    hosts: HostList,
    proxy: Option<url::Url>,
}

/// The compiled network rules.
#[derive(Debug, Clone, Default)]
pub(crate) struct NetRules {
    /// Never MITMed.
    pub(crate) passthrough: Option<HostList>,
    /// When set, only these are MITMed.
    pub(crate) intercept_only: Option<HostList>,
    /// First match wins; no match uses the global upstream.
    pub(crate) routes: Vec<Route>,
}

impl NetRules {
    /// Whether a CONNECT (or tunnel) to `target` may be MITMed.
    pub(crate) fn mitm_allowed(&self, target: &str) -> bool {
        self.mitm_allowed_any(&[target])
    }

    /// Whether a tunnel known by all of `targets` (its name and its address) may be MITMed:
    /// a passthrough of any of them keeps it opaque; `intercept_only` needs one of them.
    pub(crate) fn mitm_allowed_any(&self, targets: &[&str]) -> bool {
        if self
            .passthrough
            .as_ref()
            .is_some_and(|l| targets.iter().any(|t| l.matches(t)))
        {
            return false;
        }
        self.intercept_only
            .as_ref()
            .is_none_or(|l| targets.iter().any(|t| l.matches(t)))
    }

    /// The route of `target`: `Some(proxy or None=direct)` when a rule matches.
    pub(crate) fn route(&self, target: &str) -> Option<Option<url::Url>> {
        self.routes
            .iter()
            .find(|r| r.hosts.matches(target))
            .map(|r| r.proxy.clone())
    }
}

/// An upstream route as configured: a host rule and a proxy URL or `direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamRoute {
    pub hosts: String,
    /// `http://`, `https://`, `socks5://`, `socks5h://`, `socks4://`, `socks4a://`, or
    /// `direct`.
    pub proxy: String,
}

impl Traffic {
    /// Sets the hosts never MITMed (tunneled as is) and, when `intercept_only` is not empty,
    /// the only hosts that are. Applies to new tunnels.
    pub fn set_tls_passthrough(
        &self,
        passthrough: &[String],
        intercept_only: &[String],
    ) -> Result<()> {
        let pass = HostList::parse(passthrough)?;
        let only = HostList::parse(intercept_only)?;
        let mut g = self.net.write().unwrap_or_else(|e| e.into_inner());
        g.passthrough = pass;
        g.intercept_only = only;
        Ok(())
    }

    /// Sets per-host upstream proxies (first match wins; `direct` bypasses the global
    /// upstream).
    pub fn set_upstream_routes(&self, routes: &[UpstreamRoute]) -> Result<()> {
        let mut out = Vec::with_capacity(routes.len());
        for r in routes {
            let hosts = HostList::parse(std::slice::from_ref(&r.hosts))?
                .ok_or_else(|| Error::NetRule("empty host rule".to_owned()))?;
            let proxy = if r.proxy.trim().eq_ignore_ascii_case("direct") {
                None
            } else {
                Some(validate_proxy_url(&r.proxy)?)
            };
            out.push(Route { hosts, proxy });
        }
        self.net.write().unwrap_or_else(|e| e.into_inner()).routes = out;
        Ok(())
    }

    /// The upstream proxy for a direct send to `target` (`host:port` or a URL): the first
    /// matching route (`direct`: none), else the global upstream.
    pub fn upstream_for(&self, target: &str) -> Option<url::Url> {
        self.upstream_for_any(&[target])
    }

    /// Whether any per-host upstream route is set (a tunnel to an IP may then need its TLS
    /// name before dialing).
    pub(crate) fn has_routes(&self) -> bool {
        !self
            .net
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .routes
            .is_empty()
    }

    /// Like [`Self::upstream_for`], checking explicit routes against each name in `targets` in
    /// order (e.g. TLS SNI first, then dialed IP) before falling back to the global upstream.
    pub(crate) fn upstream_for_any(&self, targets: &[&str]) -> Option<url::Url> {
        {
            let net = self.net.read().unwrap_or_else(|e| e.into_inner());
            for target in targets {
                if let Some(route) = net.route(target) {
                    return route;
                }
            }
        }
        self.upstream
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Replaces the upstream TLS policy (verification, extra CAs, client certificates).
    pub fn set_upstream_tls(&self, policy: kage_engine::UpstreamTlsPolicy) {
        self.proxy.set_upstream_tls(policy);
    }

    /// The upstream TLS policy in force (for direct sends that should match the proxy).
    pub fn upstream_tls(&self) -> Arc<kage_engine::UpstreamTlsPolicy> {
        self.proxy.upstream_tls()
    }

    /// A listener's direct dialer, chosen at each dial: while a macOS `--tun` device runs, its
    /// interface-bound dialer (a dial must not route back into the device), else a plain one.
    pub(crate) fn direct_dialer(self: &Arc<Self>) -> crate::net::DialFn {
        #[cfg(target_os = "macos")]
        {
            let t = Arc::downgrade(self);
            let plain = crate::net::direct_dialer();
            Arc::new(move |cancel, network, addr| {
                let bound = t.upgrade().and_then(|t| {
                    t.tun
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .map(|s| s.bound_dial())
                });
                match bound {
                    Some(d) => d(cancel, network, addr),
                    None => plain(cancel, network, addr),
                }
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            crate::net::direct_dialer()
        }
    }

    /// Prepares a listener's upstream UDP socket: bound to the macOS `--tun` device's
    /// interface while one runs (only for targets [`binds_to_tun_if`] accepts).
    pub(crate) fn bind_upstream_udp(&self, s: &tokio::net::UdpSocket) -> std::io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            let srv = self.tun.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(srv) = srv {
                return crate::listener::netstack::StackHost::bind_udp(srv.as_ref(), s);
            }
        }
        let _ = s;
        Ok(())
    }

    /// A listener dialer through `--upstream`/`net.routes` (the routes read at each dial),
    /// `direct` for targets without a route.
    pub(crate) fn routed_dialer(
        self: &Arc<Self>,
        direct: crate::net::DialFn,
    ) -> crate::net::DialFn {
        let t = Arc::downgrade(self);
        crate::net::routed_dialer(
            Arc::new(move |addr: &str| match t.upgrade() {
                Some(t) => (t.upstream_for(addr), t.upstream_tls()),
                None => (None, Arc::new(kage_engine::UpstreamTlsPolicy::insecure())),
            }),
            direct,
        )
    }

    /// Turns invisible proxying on the main port on or off: origin-form requests go to their
    /// `Host`, TLS is intercepted for its SNI (clients redirected by DNS or a hosts file).
    pub fn set_invisible(&self, on: bool) {
        self.proxy.set_invisible(on);
    }

    /// Starts a reverse listener on `listen` sending every client to `target`
    /// (`http(s)://host[:port]`); returns the bound address. It stops with the proxy or
    /// [`Traffic::stop_reverse`].
    pub async fn start_reverse(self: &Arc<Self>, listen: &str, target: &str) -> Result<String> {
        let target = kage_engine::ReverseTarget::parse(target)?;
        let ln = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|source| Error::ListenReverse {
                addr: listen.to_owned(),
                source,
            })?;
        let bound = ln
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| listen.to_owned());
        let proxy = Arc::clone(&self.proxy);
        let stop = tokio_util::sync::CancellationToken::new();
        let until = stop.clone().cancelled_owned();
        let task = tokio::spawn(async move {
            if let Err(err) = proxy.serve_reverse(ln, target, until).await {
                tracing::warn!(err = %err, "[traffic] reverse listener stopped");
            }
        });
        self.reverse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(ReverseServer {
                bound: bound.clone(),
                stop,
                task,
            });
        Ok(bound)
    }

    /// Stops the reverse listener bound to `bound` and waits until the address is free;
    /// `false` when none is.
    pub async fn stop_reverse(&self, bound: &str) -> bool {
        let srv = {
            let mut all = self.reverse.lock().unwrap_or_else(|e| e.into_inner());
            let Some(i) = all.iter().position(|s| s.bound == bound) else {
                return false;
            };
            all.remove(i)
        };
        srv.stop.cancel();
        let _ = srv.task.await;
        true
    }
}

/// A running HTTP reverse listener.
pub(crate) struct ReverseServer {
    pub(crate) bound: String,
    pub(crate) stop: tokio_util::sync::CancellationToken,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

impl ReverseServer {
    pub(crate) fn close(&self) {
        self.stop.cancel();
    }
}

/// Whether traffic to `target` goes out through the macOS `--tun` interface binding: the
/// IPv4-only device routes neither loopback nor IPv6.
pub(crate) fn binds_to_tun_if(target: SocketAddr) -> bool {
    target.is_ipv4() && !target.ip().is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(r: &[&str]) -> Option<HostList> {
        HostList::parse(&r.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn passthrough_and_intercept_only() {
        let mut n = NetRules {
            passthrough: list(&["*.apple.com", "pinned.test:8443"]),
            ..NetRules::default()
        };
        assert!(!n.mitm_allowed("api.apple.com:443"));
        assert!(!n.mitm_allowed("pinned.test:8443"));
        assert!(n.mitm_allowed("pinned.test:443"));
        assert!(n.mitm_allowed("example.com:443"));
        n.intercept_only = list(&["*.target.io", "10.0.0.0/8"]);
        assert!(n.mitm_allowed("app.target.io:443"));
        assert!(n.mitm_allowed("10.1.2.3:8080"));
        assert!(!n.mitm_allowed("example.com:443"));
        // A tunnel known by its name and its address: a passthrough of either wins, and
        // intercept_only needs one of them.
        assert!(n.mitm_allowed_any(&["example.com:443", "10.1.2.3:443"]));
        assert!(!n.mitm_allowed_any(&["api.apple.com:443", "10.1.2.3:443"]));
        assert!(!n.mitm_allowed_any(&["app.target.io:8443", "pinned.test:8443"]));
        assert!(HostList::parse(&["10.0.0.0/99".to_owned()]).is_err());
        assert!(HostList::parse(&[String::new()]).unwrap().is_none());
    }

    #[test]
    fn rules_keep_scheme_ports_and_ipv6_targets() {
        let n = NetRules {
            passthrough: list(&["http://foo.test"]),
            ..NetRules::default()
        };
        assert!(!n.mitm_allowed("foo.test:80"));
        assert!(n.mitm_allowed("foo.test:443"));
        let n = NetRules {
            passthrough: list(&["::1"]),
            ..NetRules::default()
        };
        assert!(!n.mitm_allowed("[::1]:443"));
        assert!(n.mitm_allowed("[::2]:443"));
    }

    #[test]
    fn routes_first_match_and_direct() {
        let n = NetRules {
            routes: vec![
                Route {
                    hosts: list(&["*.internal"]).unwrap(),
                    proxy: None,
                },
                Route {
                    hosts: list(&["*.corp"]).unwrap(),
                    proxy: Some(url::Url::parse("socks5h://127.0.0.1:1080").unwrap()),
                },
            ],
            ..NetRules::default()
        };
        assert_eq!(n.route("a.internal:443"), Some(None));
        assert_eq!(
            n.route("http://x.corp/a")
                .flatten()
                .map(|u| u.scheme().to_owned())
                .as_deref(),
            Some("socks5h")
        );
        assert_eq!(n.route("example.com:80"), None);
    }

    #[test]
    fn passthrough_replays_are_not_recorded() {
        let dir = std::env::temp_dir().join(format!("kage-netrules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let tr = Traffic::open(&dir, crate::TrafficOptions::new("")).expect("open");
        tr.set_tls_passthrough(&["pass.test".to_owned()], &[])
            .expect("rules");
        // No nonce is registered (or waited for) for a tunneled host.
        assert!(!tr.replay_recorded("https", "pass.test:443"));
        assert!(tr.replay_recorded("https", "other.test:443"));
        assert!(
            tr.replay_recorded("http", "pass.test:80"),
            "plain http is always seen"
        );
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

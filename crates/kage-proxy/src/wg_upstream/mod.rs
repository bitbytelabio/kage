//! WireGuard tunnels as upstreams: `wireguard://NAME[,NAME…][?mode=failover|rotate]` works
//! wherever an upstream proxy URL does.
//!
//! Each tunnel is a userspace client (boringtun + smoltcp) in this process, so no TUN device,
//! routes or privileges are needed. One loopback SOCKS5 bridge per [`Traffic`] fronts all
//! tunnels, and [`WgUpstreams::dialable`] turns a `wireguard://` URL into the bridge's
//! `socks5h://…#udp`; the `#udp` fragment marks a proxy that also relays UDP.

mod bridge;
mod conf;
mod disguise;
mod tunnel;

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, LazyLock, RwLock, Weak};

use serde::Serialize;

pub use conf::WireGuardClientConfig;

use crate::error::{ProxyUrlError, Result, WireGuardError};
use crate::store::{Traffic, validate_upstream_url};
use bridge::Bridge;
use tunnel::Tunnel;

/// The URL scheme of an upstream that names tunnels.
pub(crate) const SCHEME: &str = "wireguard";
/// Limit of the comma-joined names: they travel in a SOCKS5 username (255 bytes) next to the
/// mode and the host hash.
const MAX_NAMES_BYTES: usize = 150;

/// One configured tunnel and its live session.
#[derive(Debug, Clone, Serialize)]
pub struct WireGuardUpstreamStatus {
    pub name: String,
    /// `host:port` as configured.
    pub endpoint: String,
    /// `idle`, `connecting`, `up` or `down`.
    pub state: &'static str,
    pub last_handshake_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Open TCP connections and UDP sockets.
    pub connections: usize,
    /// Why the tunnel is down; `""` otherwise.
    pub error: String,
}

/// Whether `name` can name a tunnel: 1-64 characters of `[a-z0-9._-]`, the first a letter or
/// digit.
pub fn valid_wireguard_upstream_name(name: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 64
        && name.bytes().next().is_some_and(alnum)
        && name
            .bytes()
            .all(|b| alnum(b) || matches!(b, b'.' | b'_' | b'-'))
}

/// How a group of tunnels shares the traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The first that works.
    Failover,
    /// One per target host, in turn.
    Rotate,
}

/// What a `wireguard://` URL asks for.
#[derive(Debug, PartialEq, Eq)]
struct Spec<'a> {
    mode: Mode,
    /// Comma-joined, as in the URL.
    names: &'a str,
}

impl<'a> Spec<'a> {
    fn parse(u: &'a url::Url) -> Result<Self, ProxyUrlError> {
        let bad = |reason: String| ProxyUrlError::WireGuard { reason };
        if !u.username().is_empty()
            || u.password().is_some()
            || u.port().is_some()
            || !matches!(u.path(), "" | "/")
            || u.fragment().is_some()
        {
            return Err(bad(
                "use wireguard://NAME[,NAME…][?mode=failover|rotate], nothing else".to_owned(),
            ));
        }
        let mode = match u.query() {
            None | Some("mode=failover") => Mode::Failover,
            Some("mode=rotate") => Mode::Rotate,
            Some(_) => {
                return Err(bad(
                    "the only option is mode=failover or mode=rotate".to_owned()
                ));
            }
        };
        let names = u.host_str().unwrap_or_default();
        if names.len() > MAX_NAMES_BYTES {
            return Err(bad(format!(
                "the tunnel names are longer than {MAX_NAMES_BYTES} bytes together"
            )));
        }
        let spec = Self { mode, names };
        for (i, name) in spec.names().enumerate() {
            if !valid_wireguard_upstream_name(name) {
                let name = name.to_owned();
                return Err(bad(WireGuardError::InvalidUpstreamName { name }.to_string()));
            }
            if spec.names().take(i).any(|n| n == name) {
                return Err(bad(format!("tunnel {name:?} is named twice")));
            }
        }
        Ok(spec)
    }

    fn names(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.names.split(',')
    }
}

/// Validates `u` when it is a `wireguard://` URL, dropping a lone `/`; `None` for any other
/// scheme.
pub(crate) fn validate_url(mut u: url::Url) -> Option<Result<url::Url, ProxyUrlError>> {
    if u.scheme() != SCHEME {
        return None;
    }
    if let Err(e) = Spec::parse(&u) {
        return Some(Err(e));
    }
    u.set_path("");
    Some(Ok(u))
}

/// A proxy nothing can connect to: traffic whose tunnels cannot be reached fails instead of
/// going out directly.
pub(crate) fn no_route() -> url::Url {
    static NO_ROUTE: LazyLock<url::Url> =
        LazyLock::new(|| url::Url::parse("socks5h://127.0.0.1:0#udp").expect("valid literal URL"));
    NO_ROUTE.clone()
}

/// The configured tunnels by name, shared with the bridge.
type Tunnels = RwLock<BTreeMap<String, Arc<Tunnel>>>;

/// The tunnels of one [`Traffic`] and their bridge.
#[derive(Default)]
pub(crate) struct WgUpstreams {
    tunnels: Arc<Tunnels>,
    /// Held while the tunnels are replaced, so that a close comes before or after, not between.
    bridge: RwLock<BridgeState>,
}

#[derive(Default)]
enum BridgeState {
    #[default]
    Unbound,
    Bound(Bridge),
    Closed,
}

impl WgUpstreams {
    /// `url` as consumers can dial it: a `wireguard://` URL becomes the bridge's
    /// `socks5h://…#udp`, any other is returned unchanged. `target` (`host:port` or a URL)
    /// picks the tunnel in rotate mode. Never returns a `wireguard://` URL: without a bridge the
    /// result is a URL that cannot connect.
    pub(crate) fn dialable(&self, url: url::Url, target: Option<&str>) -> url::Url {
        if url.scheme() != SCHEME {
            return url;
        }
        let bridge = self.bridge.read().unwrap_or_else(|e| e.into_inner());
        match (&*bridge, Spec::parse(&url)) {
            (BridgeState::Bound(b), Ok(spec)) => b.url(&spec, target.unwrap_or_default()),
            _ => no_route(),
        }
    }

    fn set(
        &self,
        traffic: &Weak<Traffic>,
        configs: Vec<(String, WireGuardClientConfig)>,
    ) -> Result<(), WireGuardError> {
        if let Some((name, _)) = configs
            .iter()
            .find(|(name, _)| !valid_wireguard_upstream_name(name))
        {
            return Err(WireGuardError::InvalidUpstreamName { name: name.clone() });
        }
        let mut bridge = self.bridge.write().unwrap_or_else(|e| e.into_inner());
        match &*bridge {
            BridgeState::Unbound => {
                *bridge = BridgeState::Bound(Bridge::start(Arc::clone(&self.tunnels))?);
            }
            BridgeState::Bound(_) => {}
            BridgeState::Closed => {
                return Err(WireGuardError::Bridge(io::Error::other(
                    "the proxy is closed",
                )));
            }
        }
        let stale = {
            let mut tunnels = self.tunnels.write().unwrap_or_else(|e| e.into_inner());
            let next = configs
                .into_iter()
                .map(|(name, cfg)| {
                    let live = tunnels.get(&name).filter(|t| *t.config() == cfg).cloned();
                    let tunnel =
                        live.unwrap_or_else(|| Tunnel::new(name.clone(), cfg, traffic.clone()));
                    (name, tunnel)
                })
                .collect();
            let mut old = std::mem::replace(&mut *tunnels, next);
            old.retain(|name, t| !tunnels.get(name).is_some_and(|n| Arc::ptr_eq(n, t)));
            old
        };
        for tunnel in stale.values() {
            tunnel.stop();
        }
        Ok(())
    }

    /// Ends the bridge and every tunnel for good.
    pub(crate) fn close(&self) {
        *self.bridge.write().unwrap_or_else(|e| e.into_inner()) = BridgeState::Closed;
        let tunnels = std::mem::take(&mut *self.tunnels.write().unwrap_or_else(|e| e.into_inner()));
        for tunnel in tunnels.values() {
            tunnel.stop();
        }
    }
}

impl Drop for WgUpstreams {
    fn drop(&mut self) {
        self.close();
    }
}

impl Traffic {
    /// Replaces the set of tunnels. An unchanged config keeps its live session; changed and
    /// removed ones stop. The first call binds the bridge, even with an empty list, so it must
    /// run inside a Tokio runtime.
    pub fn set_wireguard_upstreams(
        self: &Arc<Self>,
        tunnels: Vec<(String, WireGuardClientConfig)>,
    ) -> Result<()> {
        Ok(self.wg_upstreams.set(&Arc::downgrade(self), tunnels)?)
    }

    /// Validates an upstream URL and that every tunnel it names is configured.
    pub fn check_upstream(&self, raw: &str) -> Result<()> {
        self.known_upstream(raw).map(drop)
    }

    /// Validates `raw` like [`Self::check_upstream`] and returns the URL to dial for `target`,
    /// without a fragment (ready for `reqwest::Proxy`).
    pub fn resolve_upstream(&self, raw: &str, target: &str) -> Result<url::Url> {
        let url = self.known_upstream(raw)?;
        let mut url = self.wg_upstreams.dialable(url, Some(target));
        url.set_fragment(None);
        Ok(url)
    }

    /// The configured tunnels, by name.
    pub fn wireguard_upstreams(&self) -> Vec<WireGuardUpstreamStatus> {
        self.wg_upstreams
            .tunnels
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|t| t.status())
            .collect()
    }

    /// `raw` validated, with every tunnel it names configured.
    fn known_upstream(&self, raw: &str) -> Result<url::Url> {
        let url = validate_upstream_url(raw)?;
        if url.scheme() == SCHEME {
            let tunnels = self
                .wg_upstreams
                .tunnels
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(name) = Spec::parse(&url)?
                .names()
                .find(|name| !tunnels.contains_key(*name))
            {
                let name = name.to_owned();
                return Err(WireGuardError::UnknownUpstream { name }.into());
            }
        }
        Ok(url)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::error::Error;

    /// A `Traffic` in a fresh directory, closed and removed on drop.
    struct Tmp(Arc<Traffic>);

    impl Tmp {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("kage-wg-up-{}", uuid::Uuid::new_v4()));
            Self(Traffic::open(&dir, crate::TrafficOptions::new("")).unwrap())
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = self.0.close();
            let _ = std::fs::remove_dir_all(self.0.dir());
        }
    }

    fn config(endpoint: &str) -> WireGuardClientConfig {
        WireGuardClientConfig::parse(&format!(
            "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\
             Address = 10.0.0.2/32\n[Peer]\n\
             PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n\
             Endpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\n"
        ))
        .unwrap()
    }

    fn url(raw: &str) -> url::Url {
        url::Url::parse(raw).unwrap()
    }

    #[test]
    fn names_follow_the_rule() {
        for ok in ["us", "0", "us-1.a_b", &"a".repeat(64)] {
            assert!(valid_wireguard_upstream_name(ok), "{ok:?}");
        }
        for bad in ["", "US", "-us", ".us", "u s", "us~", "ü", &"a".repeat(65)] {
            assert!(!valid_wireguard_upstream_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn upstream_urls_are_validated() {
        for (raw, mode, names) in [
            ("wireguard://us", Mode::Failover, "us"),
            (" WireGuard://us,jp/ ", Mode::Failover, "us,jp"),
            ("wireguard://us?mode=failover", Mode::Failover, "us"),
            ("wireguard://us,jp?mode=rotate", Mode::Rotate, "us,jp"),
            ("wireguard://us,jp/?mode=rotate", Mode::Rotate, "us,jp"),
        ] {
            let u = validate_upstream_url(raw).unwrap();
            assert_eq!(Spec::parse(&u).unwrap(), Spec { mode, names }, "{raw}");
            assert_eq!(u.path(), "", "{raw}");
        }
        let long = ["a".repeat(64), "b".repeat(64), "c".repeat(21)].join(",");
        let long = format!("wireguard://{long}");
        for raw in [
            "wireguard://",
            "wireguard:us",
            "wireguard://us,",
            "wireguard://us,us",
            "wireguard://US",
            "wireguard://us:51820",
            "wireguard://key@us",
            "wireguard://us/path",
            "wireguard://us?mode=random",
            "wireguard://us?mode=rotate&x=1",
            "wireguard://us?",
            "wireguard://us#udp",
            &long,
        ] {
            assert_matches!(
                validate_upstream_url(raw),
                Err(Error::ProxyUrl(ProxyUrlError::WireGuard { .. })),
                "{raw}"
            );
        }
        assert!(crate::validate_proxy_url("wireguard://us").is_err());
        assert!(validate_upstream_url("ftp://127.0.0.1:21").is_err());
        assert_eq!(
            validate_upstream_url("socks5://127.0.0.1:1080#udp")
                .unwrap()
                .as_str(),
            "socks5://127.0.0.1:1080"
        );
    }

    #[tokio::test]
    async fn tunnel_urls_become_the_bridge() {
        let tmp = Tmp::new();
        let up = &tmp.0.wg_upstreams;
        let other = url("http://127.0.0.1:8080/");
        assert_eq!(up.dialable(other.clone(), Some("a.test:443")), other);
        let us = url("wireguard://us,jp");
        assert_eq!(
            up.dialable(us.clone(), None).as_str(),
            "socks5h://127.0.0.1:0#udp",
            "no bridge yet"
        );

        tmp.0.set_wireguard_upstreams(Vec::new()).unwrap();
        let first = up.dialable(us.clone(), Some("a.test:443"));
        assert_eq!(
            (first.scheme(), first.username()),
            ("socks5h", "failover~~us,jp")
        );
        assert_eq!(
            (first.host_str(), first.fragment()),
            (Some("127.0.0.1"), Some("udp"))
        );
        assert!(first.port().is_some_and(|p| p != 0));
        let token = first.password().unwrap();
        assert!(token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(kage_engine::relays_udp(&first));

        tmp.0.set_wireguard_upstreams(Vec::new()).unwrap();
        assert_eq!(up.dialable(us, Some("b.test:443")), first, "one bridge");
        let rotate = url("wireguard://us,jp?mode=rotate");
        let a = up.dialable(rotate.clone(), Some("a.test:443"));
        let parts: Vec<&str> = a.username().split('~').collect();
        assert_eq!((parts[0], parts[1].len(), parts[2]), ("rotate", 8, "us,jp"));
        assert_eq!(a, up.dialable(rotate.clone(), Some("https://A.test/x")));
        assert_ne!(a, up.dialable(rotate, Some("b.test:443")));

        up.close();
        assert_eq!(up.dialable(url("wireguard://us"), None), no_route());
        assert_matches!(
            tmp.0.set_wireguard_upstreams(Vec::new()),
            Err(Error::WireGuard(WireGuardError::Bridge(_)))
        );
    }

    #[test]
    fn the_bridge_needs_a_runtime() {
        let tmp = Tmp::new();
        assert_matches!(
            tmp.0.set_wireguard_upstreams(Vec::new()),
            Err(Error::WireGuard(WireGuardError::Bridge(_)))
        );
    }

    #[tokio::test]
    async fn only_configured_tunnels_are_accepted() {
        let tmp = Tmp::new();
        let tr = &tmp.0;
        assert_matches!(
            tr.set_wireguard_upstreams(vec![("U S".into(), config("vpn.test:1"))]),
            Err(Error::WireGuard(WireGuardError::InvalidUpstreamName { .. }))
        );
        tr.set_wireguard_upstreams(vec![("us".into(), config("vpn.test:1"))])
            .unwrap();
        tr.check_upstream("wireguard://us").unwrap();
        tr.check_upstream("http://127.0.0.1:8080").unwrap();
        for raw in ["wireguard://jp", "wireguard://us,jp"] {
            assert_matches!(
                tr.check_upstream(raw),
                Err(Error::WireGuard(WireGuardError::UnknownUpstream { name })) if name == "jp"
            );
            assert!(tr.resolve_upstream(raw, "a.test:443").is_err());
        }
        let u = tr.resolve_upstream("wireguard://us", "a.test:443").unwrap();
        assert_eq!((u.scheme(), u.username()), ("socks5h", "failover~~us"));
        assert_eq!(u.fragment(), None);
    }

    #[tokio::test]
    async fn replacing_the_set_keeps_unchanged_tunnels() {
        let tmp = Tmp::new();
        let tr = &tmp.0;
        let get = |name: &str| tr.wg_upstreams.tunnels.read().unwrap().get(name).cloned();
        tr.set_wireguard_upstreams(vec![
            ("us".into(), config("vpn.test:1")),
            ("jp".into(), config("vpn.test:2")),
        ])
        .unwrap();
        let (us, jp) = (get("us").unwrap(), get("jp").unwrap());
        tr.set_wireguard_upstreams(vec![
            ("us".into(), config("vpn.test:1")),
            ("jp".into(), config("vpn.test:3")),
        ])
        .unwrap();
        assert!(Arc::ptr_eq(&us, &get("us").unwrap()));
        assert!(!Arc::ptr_eq(&jp, &get("jp").unwrap()));
        tr.set_wireguard_upstreams(Vec::new()).unwrap();
        assert!(get("us").is_none());
    }

    /// The bridge's reply code to `request`, sent with the login of `proxy`.
    async fn reply(proxy: &url::Url, request: &[u8]) -> u8 {
        let mut conn = TcpStream::connect(("127.0.0.1", proxy.port().unwrap()))
            .await
            .unwrap();
        let (user, pass) = (proxy.username(), proxy.password().unwrap());
        let mut out = vec![5, 1, 2, 1, user.len() as u8];
        out.extend_from_slice(user.as_bytes());
        out.push(pass.len() as u8);
        out.extend_from_slice(pass.as_bytes());
        out.extend_from_slice(request);
        conn.write_all(&out).await.unwrap();
        let mut answer = Vec::new();
        conn.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer[..4], [5, 2, 1, 0]);
        answer[5]
    }

    #[tokio::test]
    async fn the_bridge_refuses_what_it_cannot_route() {
        let tmp = Tmp::new();
        tmp.0.set_wireguard_upstreams(Vec::new()).unwrap();
        let proxy = tmp.0.wg_upstreams.dialable(url("wireguard://us"), None);
        // An unknown tunnel, over TCP and UDP.
        assert_eq!(reply(&proxy, &[5, 1, 0, 1, 192, 0, 2, 1, 0, 80]).await, 1);
        assert_eq!(reply(&proxy, &[5, 3, 0, 1, 127, 0, 0, 1, 4, 0]).await, 1);
        // An association that does not name the client's port.
        assert_eq!(reply(&proxy, &[5, 3, 0, 1, 127, 0, 0, 1, 0, 0]).await, 1);
        // BIND.
        assert_eq!(reply(&proxy, &[5, 2, 0, 1, 192, 0, 2, 1, 0, 80]).await, 7);
    }
}

//! The wg-quick config of one upstream tunnel.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::error::WireGuardError;

const MAX_CONFIG_BYTES: usize = 16 * 1024;
/// `wg-quick`'s MTU over a 1500-byte link.
const DEFAULT_MTU: usize = 1420;
/// The smallest MTU IPv6 allows (RFC 8200).
const MIN_IPV6_MTU: usize = 1280;
/// The longest unknown setting name an error repeats. A base64 key alone on a line also reads as
/// `NAME =`, and is longer.
const MAX_SHOWN_NAME: usize = 24;

/// A parsed wg-quick `.conf` with exactly one peer.
#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardClientConfig {
    pub(super) private_key: [u8; 32],
    /// The tunnel's own addresses; at least one is set.
    pub(super) v4: Option<Ipv4Addr>,
    pub(super) v6: Option<Ipv6Addr>,
    pub(super) dns: Vec<IpAddr>,
    pub(super) mtu: usize,
    pub(super) peer_public: [u8; 32],
    pub(super) preshared: Option<[u8; 32]>,
    /// `host:port`, resolved at each connect.
    pub(super) endpoint: String,
    /// `AllowedIPs` as (network, prefix length).
    pub(super) allowed: Vec<(IpAddr, u8)>,
    pub(super) keepalive: Option<u16>,
}

impl fmt::Debug for WireGuardClientConfig {
    /// Never prints key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardClientConfig")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Section {
    Interface,
    Peer,
}

impl WireGuardClientConfig {
    /// Parses a wg-quick config. Errors name the key, never its value.
    pub fn parse(text: &str) -> Result<Self, WireGuardError> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(bad("it is larger than 16 KiB"));
        }
        let mut section = None;
        let mut has_peer = false;
        let (mut private_key, mut peer_public, mut preshared) = (None, None, None);
        let (mut v4, mut v6) = (None, None);
        let (mut dns, mut allowed) = (Vec::new(), Vec::new());
        let mut mtu = DEFAULT_MTU;
        let mut endpoint = None;
        let mut keepalive = None;

        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            if line.eq_ignore_ascii_case("[Interface]") {
                section = Some(Section::Interface);
                continue;
            }
            if line.eq_ignore_ascii_case("[Peer]") {
                if has_peer {
                    return Err(bad("only one [Peer] is supported"));
                }
                has_peer = true;
                section = Some(Section::Peer);
                continue;
            }
            if line.starts_with('[') {
                return Err(bad(format!("line {n}: unknown section")));
            }
            let Some((name, value)) = line.split_once('=') else {
                return Err(bad(format!("line {n} is not NAME = VALUE")));
            };
            let (name, value) = (name.trim(), value.trim());
            let Some(section) = section else {
                return Err(bad(format!("line {n} is before [Interface]")));
            };
            match (section, name.to_ascii_lowercase().as_str()) {
                (Section::Interface, "privatekey") => {
                    private_key = Some(key("PrivateKey", value)?);
                }
                (Section::Interface, "address") => {
                    for item in items(value) {
                        match network(item).map(|(ip, _)| ip) {
                            Some(IpAddr::V4(ip))
                                if !(ip.is_unspecified()
                                    || ip.is_multicast()
                                    || ip.is_broadcast()) =>
                            {
                                v4.get_or_insert(ip);
                            }
                            Some(IpAddr::V6(ip)) if !(ip.is_unspecified() || ip.is_multicast()) => {
                                v6.get_or_insert(ip);
                            }
                            _ => {
                                return Err(bad(
                                    "Address must be host addresses (IP or IP/PREFIX)",
                                ));
                            }
                        }
                    }
                }
                // The other entries are search domains.
                (Section::Interface, "dns") => {
                    dns.extend(items(value).filter_map(|s| s.parse::<IpAddr>().ok()));
                }
                (Section::Interface, "mtu") => {
                    mtu = value
                        .parse()
                        .ok()
                        .filter(|m| (576..=9000).contains(m))
                        .ok_or_else(|| bad("MTU must be 576 to 9000"))?;
                }
                (
                    Section::Interface,
                    "listenport" | "table" | "fwmark" | "saveconfig" | "preup" | "postup"
                    | "predown" | "postdown",
                ) => {}
                (Section::Peer, "publickey") => peer_public = Some(key("PublicKey", value)?),
                (Section::Peer, "presharedkey") => preshared = Some(key("PresharedKey", value)?),
                (Section::Peer, "endpoint") => {
                    if !valid_endpoint(value) {
                        return Err(bad("Endpoint must be HOST:PORT or [IPv6]:PORT"));
                    }
                    endpoint = Some(value.to_owned());
                }
                (Section::Peer, "allowedips") => {
                    for item in items(value) {
                        allowed.push(
                            network(item)
                                .ok_or_else(|| bad("AllowedIPs must be IP or IP/PREFIX"))?,
                        );
                    }
                }
                (Section::Peer, "persistentkeepalive") => {
                    let secs: u16 = if value.eq_ignore_ascii_case("off") {
                        0
                    } else {
                        value.parse().map_err(|_| {
                            bad("PersistentKeepalive must be off or a number of seconds up to 65535")
                        })?
                    };
                    keepalive = Some(secs).filter(|s| *s != 0);
                }
                _ if name.len() <= MAX_SHOWN_NAME
                    && name.bytes().all(|b| b.is_ascii_alphanumeric()) =>
                {
                    let section = match section {
                        Section::Interface => "[Interface]",
                        Section::Peer => "[Peer]",
                    };
                    return Err(bad(format!(
                        "line {n}: {name:?} is not supported in {section}"
                    )));
                }
                _ => return Err(bad(format!("line {n}: unknown setting"))),
            }
        }

        let missing = |name: &str| bad(format!("{name} is missing"));
        let private_key = private_key.ok_or_else(|| missing("PrivateKey"))?;
        if v4.is_none() && v6.is_none() {
            return Err(missing("Address"));
        }
        if !has_peer {
            return Err(missing("[Peer]"));
        }
        if v6.is_some() && mtu < MIN_IPV6_MTU {
            return Err(bad("MTU must be at least 1280 with an IPv6 Address"));
        }
        if allowed.is_empty() {
            return Err(missing("AllowedIPs"));
        }
        Ok(Self {
            private_key,
            v4,
            v6,
            dns,
            mtu,
            peer_public: peer_public.ok_or_else(|| missing("PublicKey"))?,
            preshared,
            endpoint: endpoint.ok_or_else(|| missing("Endpoint"))?,
            allowed,
            keepalive,
        })
    }

    /// Whether `AllowedIPs` covers `ip`.
    pub(super) fn allows(&self, ip: IpAddr) -> bool {
        self.allowed.iter().any(|&(net, prefix)| match (net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                (net.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                (net.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(prefix)
            }
            _ => false,
        })
    }

    /// Whether the tunnel has an address of `ip`'s family.
    pub(super) fn has_family(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.v4.is_some(),
            IpAddr::V6(_) => self.v6.is_some(),
        }
    }
}

fn bad(reason: impl Into<String>) -> WireGuardError {
    WireGuardError::ClientConfig {
        reason: reason.into(),
    }
}

/// The base64 32-byte key `value` of the setting `name`.
fn key(name: &str, value: &str) -> Result<[u8; 32], WireGuardError> {
    STANDARD
        .decode(value)
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(|| bad(format!("{name} is not a base64 32-byte key")))
}

/// The entries of a comma-separated value.
fn items(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// `IP[/PREFIX]`; without a prefix the address alone.
fn network(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (s, None),
    };
    let ip: IpAddr = ip.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.trim().parse().ok().filter(|p| *p <= max)?,
        None => max,
    };
    Some((ip, prefix))
}

/// `HOST:PORT` or `[IPv6]:PORT`.
fn valid_endpoint(s: &str) -> bool {
    if s.starts_with('[') {
        return s.parse::<SocketAddrV6>().is_ok_and(|a| a.port() != 0);
    }
    s.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            && port.parse::<u16>().is_ok_and(|p| p != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PUBLIC: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const PRESHARED: &str = "/UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak=";

    fn minimal() -> String {
        format!(
            "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.0.0.2\n\n[Peer]\n\
             PublicKey = {PUBLIC}\nEndpoint = vpn.test:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
    }

    fn reason(text: &str) -> String {
        match WireGuardClientConfig::parse(text) {
            Err(WireGuardError::ClientConfig { reason }) => reason,
            other => panic!("not a config error: {other:?}"),
        }
    }

    #[test]
    fn full_config_is_parsed() {
        let text = format!(
            "# provider file\r\n[interface]\r\nprivatekey={PRIVATE}\r\nListenPort = 51820\r\n\
             Address = 10.0.0.2/24, fd00::2/64 # both\r\nADDRESS = 10.0.0.3/32\r\n\
             DNS = 10.0.0.1, corp.example\r\nDNS = fd00::1\r\nMTU = 1380\r\n\
             PostUp = iptables -A FORWARD -i %i -j ACCEPT; a=b\r\nTable = off\r\n\r\n\
             [PEER]\r\nPublicKey = {PUBLIC}\r\nPresharedKey = {PRESHARED}\r\n\
             Endpoint = [2001:db8::1]:51820\r\nAllowedIPs = 10.9.8.7/8, 192.0.2.1\r\n\
             AllowedIPs = ::/0\r\nPersistentKeepalive = 25\r\n"
        );
        let c = WireGuardClientConfig::parse(&text).unwrap();
        assert_eq!(c.private_key.to_vec(), STANDARD.decode(PRIVATE).unwrap());
        assert_eq!(c.peer_public.to_vec(), STANDARD.decode(PUBLIC).unwrap());
        assert_eq!(
            c.preshared.unwrap().to_vec(),
            STANDARD.decode(PRESHARED).unwrap()
        );
        assert_eq!(c.v4, Some(Ipv4Addr::new(10, 0, 0, 2)), "the first one");
        assert_eq!(c.v6, Some("fd00::2".parse().unwrap()));
        assert_eq!(
            c.dns,
            ["10.0.0.1", "fd00::1"].map(|s| s.parse::<IpAddr>().unwrap())
        );
        assert_eq!((c.mtu, c.keepalive), (1380, Some(25)));
        assert_eq!(c.endpoint, "[2001:db8::1]:51820");
        for (ip, covered) in [
            ("10.255.0.1", true),
            ("11.0.0.1", false),
            ("192.0.2.1", true),
            ("192.0.2.2", false),
            ("2001:db8::5", true),
        ] {
            assert_eq!(c.allows(ip.parse().unwrap()), covered, "{ip}");
        }
    }

    #[test]
    fn defaults_and_families() {
        let c = WireGuardClientConfig::parse(&minimal()).unwrap();
        assert_eq!((c.mtu, c.keepalive, c.preshared), (1420, None, None));
        assert!(c.dns.is_empty() && c.v6.is_none());
        assert!(c.allows("203.0.113.9".parse().unwrap()));
        assert!(!c.allows("2001:db8::1".parse().unwrap()));
        assert!(!c.has_family("2001:db8::1".parse().unwrap()));
        for off in ["off", "0"] {
            let text = format!("{}PersistentKeepalive = {off}\n", minimal());
            let c = WireGuardClientConfig::parse(&text).unwrap();
            assert_eq!(c.keepalive, None);
        }
    }

    #[test]
    fn each_required_key_is_named_when_missing() {
        for name in [
            "PrivateKey",
            "Address",
            "PublicKey",
            "Endpoint",
            "AllowedIPs",
        ] {
            let text: String = minimal()
                .lines()
                .filter(|l| !l.starts_with(name))
                .map(|l| format!("{l}\n"))
                .collect();
            assert_eq!(reason(&text), format!("{name} is missing"));
        }
        let interface = minimal().split("[Peer]").next().unwrap().to_owned();
        assert_eq!(reason(&interface), "[Peer] is missing");
    }

    #[test]
    fn malformed_values_are_refused() {
        for (from, to, name) in [
            ("10.0.0.2", "0.0.0.0", "Address"),
            ("10.0.0.2", "224.0.0.1/32", "Address"),
            ("10.0.0.2", "255.255.255.255", "Address"),
            ("10.0.0.2", "10.0.0.2, ff02::1", "Address"),
            ("10.0.0.2", "10.0.0.2/33", "Address"),
            ("10.0.0.2", "::", "Address"),
            ("vpn.test:51820", "vpn.test", "Endpoint"),
            ("vpn.test:51820", "vpn.test:0", "Endpoint"),
            ("vpn.test:51820", "2001:db8::1:51820", "Endpoint"),
            ("vpn.test:51820", "[2001:db8::1]", "Endpoint"),
            ("0.0.0.0/0", "0.0.0.0/64", "AllowedIPs"),
            ("0.0.0.0/0", "example.com", "AllowedIPs"),
            ("[Peer]", "MTU = 500\n[Peer]", "MTU"),
            ("[Peer]", "Address = fd00::2\nMTU = 1200\n[Peer]", "MTU"),
            (PUBLIC, "c2hvcnQ=", "PublicKey"),
            (PRIVATE, "", "PrivateKey"),
        ] {
            let why = reason(&minimal().replace(from, to));
            assert!(why.starts_with(name), "{to:?}: {why}");
        }
    }

    #[test]
    fn unsupported_files_are_refused() {
        let two = format!("{}[Peer]\nPublicKey = {PUBLIC}\n", minimal());
        assert_eq!(reason(&two), "only one [Peer] is supported");
        let amnezia = minimal().replace("[Peer]", "Jc = 4\n[Peer]");
        assert_eq!(
            reason(&amnezia),
            "line 5: \"Jc\" is not supported in [Interface]"
        );
        assert_eq!(reason("MTU = 1420\n"), "line 1 is before [Interface]");
        assert_eq!(
            reason(&format!("{}{}", minimal(), "#".repeat(MAX_CONFIG_BYTES))),
            "it is larger than 16 KiB"
        );
    }

    #[test]
    fn key_material_stays_out_of_errors_and_debug() {
        let alone = PRIVATE.trim_end_matches('=');
        for text in [
            minimal().replace("PrivateKey = ", ""),
            minimal().replace("PrivateKey = ", "PrivateKey "),
            minimal().replace("PrivateKey = ", "PrivateKey: "),
            minimal().replace(PRIVATE, &format!("{alone}x")),
            minimal().replace("PrivateKey = ", "Private = "),
            format!("{PRIVATE}\n"),
            format!("[{PRIVATE}]\n"),
        ] {
            let err = WireGuardClientConfig::parse(&text).unwrap_err();
            for shown in [err.to_string(), format!("{err:?}")] {
                assert!(!shown.contains(alone), "{shown}");
            }
        }
        let c = WireGuardClientConfig::parse(&minimal()).unwrap();
        let shown = format!("{c:?}");
        assert!(shown.contains("vpn.test:51820"));
        assert!(
            !shown.contains(alone) && !shown.contains("private"),
            "{shown}"
        );
        assert!(!shown.contains(&format!("{:?}", c.private_key)), "{shown}");
    }
}

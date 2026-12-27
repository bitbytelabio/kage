//! Reserved addresses: loopback, link-local, metadata, multicast, private, and IPv4-embedded IPv6
//! ranges. The decisions are proved in [`crate::ip`]; this module parses and names them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ip::{self, Ip, Kind, Opened};
use crate::target::{parse_netip_addr, unmap_ip};

/// An address that can never be exempt from target approval.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{host} is {kind} address and can never be exempt from target approval")]
pub struct ReservedAddress {
    pub host: String,
    /// The address class, such as `a loopback`.
    pub kind: &'static str,
}

impl From<IpAddr> for Ip {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.into()),
            IpAddr::V6(v6) => Self::V6(v6.into()),
        }
    }
}

impl From<Ip> for IpAddr {
    fn from(ip: Ip) -> Self {
        match ip {
            Ip::V4(v4) => Self::V4(Ipv4Addr::from(v4)),
            Ip::V6(v6) => Self::V6(Ipv6Addr::from(v6)),
        }
    }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Unspecified => "the unspecified",
        Kind::Loopback => "a loopback",
        Kind::Metadata => "an instance-metadata",
        Kind::LinkLocal => "a link-local (metadata range)",
        Kind::Multicast => "a multicast",
        Kind::Reserved => "a reserved",
        Kind::SiteLocal => "a site-local",
    }
}

fn validate_cidr_exemption(host: &str) -> Result<(), ReservedAddress> {
    let err = |kind: &'static str| {
        Err(ReservedAddress {
            host: host.to_string(),
            kind,
        })
    };
    let Some((addr_str, bits_str)) = host.split_once('/') else {
        return err("an invalid CIDR");
    };
    let Ok(bits) = bits_str.parse::<u32>() else {
        return err("an invalid CIDR");
    };
    let Ok(ip) = addr_str.parse::<IpAddr>() else {
        return err("an invalid CIDR");
    };
    if bits > if ip.is_ipv4() { 32 } else { 128 } {
        return err("an invalid CIDR");
    }
    ip::forbidden_net(ip.into(), bits).map_or(Ok(()), |kind| err(kind_name(kind)))
}

/// Checks the normalized host (IP or CIDR) of an operator exemption.
/// Non-IP hostnames pass here (protected at check time by [`voids_exemption`]).
pub fn validate_exemption_host(host: &str) -> Result<(), ReservedAddress> {
    if host.contains('/') {
        return validate_cidr_exemption(host);
    }
    let Some(raw_addr) = parse_netip_addr(host) else {
        return Ok(());
    };
    match ip::forbidden(raw_addr.into()) {
        Some(kind) => Err(ReservedAddress {
            host: host.to_string(),
            kind: kind_name(kind),
        }),
        None => Ok(()),
    }
}

/// Reports whether `addr` is private, loopback, link-local,
/// unspecified, multicast, transition/tunnelled, or an instance-metadata address.
/// `None` (invalid address) returns `true` (fail closed).
pub fn is_non_public_addr(addr: Option<IpAddr>) -> bool {
    addr.is_none_or(|ip| ip::non_public(unmap_ip(ip).into()))
}

/// `voidsExemption`: reports whether a resolved IP string voids a stored
/// exemption on a domain name (invalid IP fails closed).
pub fn voids_exemption(ip: &str) -> bool {
    is_non_public_addr(parse_netip_addr(ip))
}

/// The IPv4 address embedded by a 1:1 translation prefix (IPv4-mapped, SIIT
/// `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96`, IPv4-compatible `::/96` minus `::` and `::1`);
/// otherwise `ip` unchanged. 6to4 and Teredo are tunnels, not translations, and stay IPv6.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip::canonical(ip.into()).into()
}

/// Reports whether `ip` is a cloud instance-metadata address, after unwrapping every IPv4
/// embedding (IPv4-mapped, SIIT, NAT64, IPv4-compatible, 6to4, Teredo client and server).
pub fn is_metadata_addr(ip: IpAddr) -> bool {
    ip::metadata(ip.into())
}

/// Reports whether no operator exemption may ever cover `ip`: loopback, unspecified,
/// link-local, metadata, multicast, reserved, site-local, or one embedding such an address.
pub fn is_forbidden_exemption_addr(ip: IpAddr) -> bool {
    ip::forbidden(ip.into()).is_some()
}

/// Which non-public destinations an outbound dial may reach (see [`is_dial_blocked`]).
/// The default refuses every non-public address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DialPolicy {
    /// Allow private networks: RFC 1918, CGNAT `100.64.0.0/10`, benchmarking `198.18.0.0/15`,
    /// and IPv6 unique-local `fc00::/7`.
    pub allow_private: bool,
    /// Allow loopback (`127.0.0.0/8`, `::1`, and their 1:1 translations).
    pub allow_loopback: bool,
}

/// Reports whether an outbound dial to `ip` is refused under `policy`.
///
/// Metadata addresses (in any embedding) and addresses no exemption may cover are always
/// refused. Public addresses behind a translation prefix are judged by their IPv4 address, so
/// public NAT64 (`64:ff9b::/96`, DNS64 networks) is allowed; tunnels (6to4, Teredo), local
/// NAT64, IETF protocol assignments and discard-only addresses are always refused.
pub fn is_dial_blocked(ip: IpAddr, policy: DialPolicy) -> bool {
    ip::dial_blocked(
        ip.into(),
        Opened {
            private: policy.allow_private,
            loopback: policy.allow_loopback,
        },
    )
}

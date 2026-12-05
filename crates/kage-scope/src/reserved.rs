//! Reserved addresses: loopback, link-local, metadata, multicast and private ranges.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::target::{parse_netip_addr, unmap_ip};

const METADATA_ADDRS: &[IpAddr] = &[
    // AWS IMDS over IPv6: fd00:ec2::254
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
    // Alibaba Cloud metadata: 100.100.100.200
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
];

/// An address that can never be exempt from target approval.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{host} is {kind} address and can never be exempt from target approval")]
pub struct ReservedAddress {
    pub host: String,
    /// The address class, such as `a loopback`.
    pub kind: &'static str,
}

fn is_link_local_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

/// Checks the normalized host of an operator exemption.
/// Non-IP hostnames pass here (protected at check time by [`voids_exemption`]).
pub fn validate_exemption_host(host: &str) -> Result<(), ReservedAddress> {
    let Some(raw_addr) = parse_netip_addr(host) else {
        return Ok(());
    };
    let addr = unmap_ip(raw_addr);
    let mut kind = if addr.is_loopback() {
        "a loopback"
    } else if addr.is_unspecified() {
        "the unspecified"
    } else if is_link_local_unicast(addr) {
        "a link-local (metadata range)"
    } else if addr.is_multicast() {
        "a multicast"
    } else {
        ""
    };
    for &m in METADATA_ADDRS {
        if addr == m {
            kind = "an instance-metadata";
        }
    }
    if !kind.is_empty() {
        return Err(ReservedAddress {
            host: host.to_string(),
            kind,
        });
    }
    Ok(())
}

/// Reports whether `addr` is private, loopback, link-local,
/// unspecified, multicast, or an instance-metadata address. `None` (invalid
/// address) returns `true` (fail closed).
pub fn is_non_public_addr(addr: Option<IpAddr>) -> bool {
    let Some(raw) = addr else {
        return true;
    };
    let addr = unmap_ip(raw);
    is_private_ip(addr) || validate_exemption_host(&addr.to_string()).is_err()
}

/// `voidsExemption`: reports whether a resolved IP string voids a stored
/// exemption on a domain name (invalid IP fails closed).
pub fn voids_exemption(ip: &str) -> bool {
    is_non_public_addr(parse_netip_addr(ip))
}

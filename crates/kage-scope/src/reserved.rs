//! Reserved addresses: loopback, link-local, metadata, multicast, private, and IPv4-embedded IPv6
//! ranges.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::target::{parse_netip_addr, unmap_ip};

const METADATA_ADDRS: &[IpAddr] = &[
    // AWS IMDS over IPv6: fd00:ec2::254
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
    // Alibaba Cloud metadata: 100.100.100.200
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    // Azure WireServer: 168.63.129.16
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    // AWS / GCP / Azure / OpenStack IMDS: 169.254.169.254
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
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

fn is_site_local_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfec0
}

fn is_v4_this_network(v4: Ipv4Addr) -> bool {
    v4.octets()[0] == 0
}

fn is_v4_reserved_or_broadcast(v4: Ipv4Addr) -> bool {
    v4.octets()[0] >= 240
}

fn is_v4_cgnat(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xc0) == 64
}

fn is_v4_benchmarking(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

fn is_v4_ietf_protocol(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 192 && o[1] == 0 && o[2] == 0
}

fn is_v6_nat64_local(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001
}

fn is_v6_discard(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0
}

/// Extracts the IPv4 address a 1:1 translation prefix embeds in its low 32 bits:
/// - `::ffff:0:0/96` (IPv4-mapped)
/// - `::ffff:0:0:0/96` (IPv4-translated, RFC 2765)
/// - `64:ff9b::/96` (NAT64 well-known, RFC 6052)
/// - `::/96` (IPv4-compatible, RFC 4291, excluding `::` and `::1`)
fn translated_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let o = v6.octets();
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let low = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    // IPv4-translated: ::ffff:0:a.b.c.d
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
        return Some(low);
    }
    // NAT64 well-known: 64:ff9b::a.b.c.d
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return Some(low);
    }
    // Deprecated IPv4-compatible: ::a.b.c.d (excluding :: and ::1, handled natively)
    if s[0] == 0
        && s[1] == 0
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
        && !v6.is_unspecified()
        && !v6.is_loopback()
    {
        return Some(low);
    }
    None
}

/// Extracts an embedded IPv4 address from transition/translation IPv6 ranges: the 1:1
/// translation prefixes of [`translated_ipv4`], plus
/// - `2002::/16` (6to4, RFC 3056 — bits 16..48)
/// - `2001::/32` (Teredo, RFC 4380 — inverted client IPv4 in bits 96..128)
fn embedded_ipv4s(v6: Ipv6Addr) -> [Option<Ipv4Addr>; 2] {
    if let Some(v4) = translated_ipv4(v6) {
        return [Some(v4), None];
    }
    let s = v6.segments();
    let o = v6.octets();
    // 6to4: 2002:aabb:ccdd::
    if s[0] == 0x2002 {
        return [Some(Ipv4Addr::new(o[2], o[3], o[4], o[5])), None];
    }
    // Teredo: 2001:0000:<server-v4>:<flags>:<port>:<~client-v4>
    if s[0] == 0x2001 && s[1] == 0x0000 {
        let server = Ipv4Addr::new(o[4], o[5], o[6], o[7]);
        let client = Ipv4Addr::new(!o[12], !o[13], !o[14], !o[15]);
        return [Some(client), Some(server)];
    }
    [None, None]
}

fn is_transition_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    // NAT64 well-known/local, IPv4-translated, IPv4-compatible, 6to4, Teredo, Discard.
    (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || is_v6_nat64_local(v6)
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        || s[0] == 0x2002
        || (s[0] == 0x2001 && s[1] == 0x0000)
        || is_v6_discard(v6)
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || is_v4_cgnat(v4) || is_v4_benchmarking(v4) || is_v4_ietf_protocol(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || is_transition_v6(v6)
                || embedded_ipv4s(v6)
                    .into_iter()
                    .flatten()
                    .any(|v4| is_private_ip(IpAddr::V4(v4)))
        }
    }
}

fn forbidden_ip_kind(raw_addr: IpAddr) -> Option<&'static str> {
    let addr = unmap_ip(raw_addr);
    for &m in METADATA_ADDRS {
        if addr == m {
            return Some("an instance-metadata");
        }
    }
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                Some("a loopback")
            } else if v4.is_unspecified() || is_v4_this_network(v4) {
                Some("the unspecified")
            } else if v4.is_link_local() {
                Some("a link-local (metadata range)")
            } else if v4.is_multicast() {
                Some("a multicast")
            } else if is_v4_reserved_or_broadcast(v4) {
                Some("a reserved")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return Some("a loopback");
            }
            if v6.is_unspecified() {
                return Some("the unspecified");
            }
            if is_link_local_unicast(IpAddr::V6(v6)) {
                return Some("a link-local (metadata range)");
            }
            if v6.is_multicast() {
                return Some("a multicast");
            }
            if is_site_local_v6(v6) {
                return Some("a site-local");
            }
            for v4 in embedded_ipv4s(v6).into_iter().flatten() {
                if let Some(kind) = forbidden_ip_kind(IpAddr::V4(v4)) {
                    return Some(kind);
                }
            }
            None
        }
    }
}

fn v4_range(base: Ipv4Addr, prefix: u32) -> (u32, u32) {
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = u32::from(base) & mask;
    (start, start | !mask)
}

fn v6_range(base: Ipv6Addr, prefix: u32) -> (u128, u128) {
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix)
    };
    let start = u128::from(base) & mask;
    (start, start | !mask)
}

fn overlaps_u32(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn overlaps_u128(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

const FORBIDDEN_V4_RANGES: &[(Ipv4Addr, u32, &str)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8, "the unspecified"),
    (
        Ipv4Addr::new(100, 100, 100, 200),
        32,
        "an instance-metadata",
    ),
    (Ipv4Addr::new(127, 0, 0, 0), 8, "a loopback"),
    (Ipv4Addr::new(168, 63, 129, 16), 32, "an instance-metadata"),
    (
        Ipv4Addr::new(169, 254, 169, 254),
        32,
        "an instance-metadata",
    ),
    (
        Ipv4Addr::new(169, 254, 0, 0),
        16,
        "a link-local (metadata range)",
    ),
    (Ipv4Addr::new(224, 0, 0, 0), 4, "a multicast"),
    (Ipv4Addr::new(240, 0, 0, 0), 4, "a reserved"),
];

fn forbidden_v4_cidr_kind(range: (u32, u32)) -> Option<&'static str> {
    for &(net, prefix, kind) in FORBIDDEN_V4_RANGES {
        if overlaps_u32(range, v4_range(net, prefix)) {
            return Some(kind);
        }
    }
    None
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
    match ip {
        IpAddr::V4(v4) => {
            if bits > 32 {
                return err("an invalid CIDR");
            }
            if let Some(kind) = forbidden_v4_cidr_kind(v4_range(v4, bits)) {
                return err(kind);
            }
        }
        IpAddr::V6(v6) => {
            if bits > 128 {
                return err("an invalid CIDR");
            }
            let r = v6_range(v6, bits);
            // Direct forbidden IPv6 ranges.
            let direct: &[(Ipv6Addr, u32, &'static str)] = &[
                (Ipv6Addr::UNSPECIFIED, 128, "the unspecified"),
                (Ipv6Addr::LOCALHOST, 128, "a loopback"),
                (
                    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
                    128,
                    "an instance-metadata",
                ),
                (
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
                    10,
                    "a link-local (metadata range)",
                ),
                (
                    Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0),
                    10,
                    "a site-local",
                ),
                (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8, "a multicast"),
            ];
            for &(net, prefix, kind) in direct {
                if overlaps_u128(r, v6_range(net, prefix)) {
                    return err(kind);
                }
            }
            // /96 prefixes embedding an IPv4 address in the low 32 bits.
            let v4_embed_96: &[Ipv6Addr] = &[
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),           // ::/96
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),      // ::ffff:0:0/96
                Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0),      // ::ffff:0:0:0/96
                Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), // 64:ff9b::/96
            ];
            for &prefix_base in v4_embed_96 {
                let p = v6_range(prefix_base, 96);
                if overlaps_u128(r, p) {
                    let lo = (r.0.max(p.0) & 0xffff_ffff) as u32;
                    let hi = (r.1.min(p.1) & 0xffff_ffff) as u32;
                    if let Some(kind) = forbidden_v4_cidr_kind((lo, hi)) {
                        return err(kind);
                    }
                }
            }
            // 6to4 (2002::/16, IPv4 in bits 16..48) and Teredo (2001::/32).
            let six_to_four = v6_range(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16);
            if overlaps_u128(r, six_to_four) {
                let lo = ((r.0.max(six_to_four.0) >> 80) & 0xffff_ffff) as u32;
                let hi = ((r.1.min(six_to_four.1) >> 80) & 0xffff_ffff) as u32;
                if let Some(kind) = forbidden_v4_cidr_kind((lo, hi)) {
                    return err(kind);
                }
            }
            let teredo = v6_range(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32);
            if overlaps_u128(r, teredo) {
                if bits <= 32 {
                    return err("a reserved");
                }
                // Server IPv4 in bits 32..64, client IPv4 inverted in the low 32 bits.
                let (s, e) = (r.0.max(teredo.0), r.1.min(teredo.1));
                let server = (
                    ((s >> 64) & 0xffff_ffff) as u32,
                    ((e >> 64) & 0xffff_ffff) as u32,
                );
                if let Some(kind) = forbidden_v4_cidr_kind(server) {
                    return err(kind);
                }
                if let Some(kind) = forbidden_v4_cidr_kind((!(e as u32), !(s as u32))) {
                    return err(kind);
                }
            }
        }
    }
    Ok(())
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
    if let Some(kind) = forbidden_ip_kind(raw_addr) {
        return Err(ReservedAddress {
            host: host.to_string(),
            kind,
        });
    }
    Ok(())
}

/// Reports whether `addr` is private, loopback, link-local,
/// unspecified, multicast, transition/tunnelled, or an instance-metadata address.
/// `None` (invalid address) returns `true` (fail closed).
pub fn is_non_public_addr(addr: Option<IpAddr>) -> bool {
    let Some(raw) = addr else {
        return true;
    };
    let addr = unmap_ip(raw);
    is_private_ip(addr) || forbidden_ip_kind(addr).is_some()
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
    match ip {
        IpAddr::V6(v6) => translated_ipv4(v6).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Reports whether `ip` is a cloud instance-metadata address, after unwrapping every IPv4
/// embedding (IPv4-mapped, SIIT, NAT64, IPv4-compatible, 6to4, Teredo client and server).
pub fn is_metadata_addr(ip: IpAddr) -> bool {
    if METADATA_ADDRS.contains(&ip) {
        return true;
    }
    let IpAddr::V6(v6) = ip else {
        return false;
    };
    embedded_ipv4s(v6)
        .into_iter()
        .flatten()
        .any(|v4| METADATA_ADDRS.contains(&IpAddr::V4(v4)))
}

/// Reports whether no operator exemption may ever cover `ip`: loopback, unspecified,
/// link-local, metadata, multicast, reserved, site-local, or one embedding such an address.
pub fn is_forbidden_exemption_addr(ip: IpAddr) -> bool {
    forbidden_ip_kind(ip).is_some()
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
    let addr = canonical_ip(ip);
    if is_metadata_addr(addr) {
        return true;
    }
    if addr.is_loopback() {
        return !policy.allow_loopback;
    }
    if forbidden_ip_kind(addr).is_some() {
        return true;
    }
    if is_non_public_addr(Some(addr)) {
        return !(policy.allow_private && is_private_class(addr));
    }
    false
}

/// The private networks [`DialPolicy::allow_private`] admits.
fn is_private_class(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || is_v4_cgnat(v4) || is_v4_benchmarking(v4),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

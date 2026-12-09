//! Normalized network targets: URL, host, `host:port`, IP literal and CIDR parsing.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::addr::join_host_port;

pub const TARGET_DOMAIN: &str = "domain";
pub const TARGET_IP: &str = "ip";
pub const TARGET_CIDR: &str = "cidr";

/// One network target a tool call declares, in normalized form (`Target`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Target {
    #[serde(rename = "Kind")]
    pub kind: String,
    #[serde(rename = "Host")]
    pub host: String,
    #[serde(rename = "Port")]
    pub port: i64,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port == 0 {
            f.write_str(&self.host)
        } else {
            f.write_str(&join_host_port(&self.host, &self.port.to_string()))
        }
    }
}

fn scheme_port(scheme_lower: &str) -> i64 {
    match scheme_lower {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        "ftp" => 21,
        _ => 0,
    }
}

/// Path unescaping: decodes `%XX` hex escapes, leaves `+` as
/// literal `+`, returns `Err` on invalid `%` escapes.
fn path_unescape(s: &str) -> Result<String, ()> {
    if !s.contains('%') {
        return Ok(s.to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = from_hex(bytes[i + 1]).ok_or(())?;
            let lo = from_hex(bytes[i + 2]).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses an IP address (accepting IPv6
/// zone suffixes like `fe80::1%eth0` and stripping the zone).
pub fn parse_netip_addr(s: &str) -> Option<IpAddr> {
    if let Some((ip_part, zone)) = s.split_once('%') {
        // Only IPv6 may carry a zone, and the zone cannot be empty.
        if zone.is_empty() || !ip_part.contains(':') {
            return None;
        }
        return ip_part.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    s.parse::<IpAddr>().ok()
}

/// Unmaps an IPv4-mapped IPv6 address (`::ffff:a.b.c.d` → `a.b.c.d`).
pub fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Formats an `IpAddr` in canonical text form.
pub fn format_netip_addr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                format!("::ffff:{v4}")
            } else {
                v6.to_string()
            }
        }
    }
}

/// Parses a CIDR prefix and returns it with the host bits masked off, as text.
pub fn parse_netip_prefix_masked(s: &str) -> Option<String> {
    let (addr_str, bits_str) = s.split_once('/')?;
    if addr_str.contains('%') {
        return None;
    }
    // Reject empty, sign, or leading zeros in prefix length (matching netip.ParsePrefix).
    if bits_str.is_empty()
        || !bits_str.bytes().all(|b| b.is_ascii_digit())
        || (bits_str.len() > 1 && bits_str.starts_with('0'))
    {
        return None;
    }
    let bits: u32 = bits_str.parse().ok()?;
    let addr: IpAddr = addr_str.parse().ok()?;
    match addr {
        IpAddr::V4(v4) => {
            if bits > 32 {
                return None;
            }
            let mask = if bits == 0 {
                0u32
            } else {
                u32::MAX << (32 - bits)
            };
            let masked = Ipv4Addr::from(u32::from(v4) & mask);
            Some(format!("{masked}/{bits}"))
        }
        IpAddr::V6(v6) => {
            if bits > 128 {
                return None;
            }
            let mask = if bits == 0 {
                0u128
            } else {
                u128::MAX << (128 - bits)
            };
            let masked = Ipv6Addr::from(u128::from(v6) & mask);
            Some(format!("{}/{bits}", format_netip_addr(IpAddr::V6(masked))))
        }
    }
}

/// Parses one target written as a URL, host, host:port,
/// `[IPv6]:port`, IP literal, or CIDR.
pub fn normalize_target(raw: &str) -> (Target, bool) {
    let mut raw = raw.trim();
    let mut def = 0i64;
    let mut is_url = false;
    if let Some(i) = raw.find("://")
        && i > 0
    {
        is_url = true;
        let scheme_lower = raw[..i].to_ascii_lowercase();
        def = scheme_port(&scheme_lower);
        raw = &raw[i + 3..];
        let special = matches!(
            scheme_lower.as_str(),
            "http" | "https" | "ws" | "wss" | "ftp"
        );
        let end = if special {
            raw.find(['/', '\\', '?', '#'])
        } else {
            raw.find(['/', '?', '#'])
        };
        if let Some(end) = end {
            raw = &raw[..end];
        }
        if let Some(at) = raw.rfind('@') {
            raw = &raw[at + 1..];
        }
    }

    let mut host = raw;
    let mut port = "";
    if let Some(after_open) = raw.strip_prefix('[') {
        let Some(end) = after_open.find(']') else {
            return (Target::default(), false);
        };
        host = &after_open[..end];
        let rest = &after_open[end + 1..];
        if !rest.is_empty() {
            let Some(p) = rest.strip_prefix(':') else {
                return (Target::default(), false);
            };
            port = p;
        }
    } else if raw.bytes().filter(|&b| b == b':').count() == 1
        && let Some((h, p)) = raw.split_once(':')
    {
        host = h;
        port = p;
    }

    let host_owned;
    let host_ref = if is_url && !raw.starts_with('[') {
        if let Ok(decoded) = path_unescape(host) {
            host_owned = decoded;
            host_owned.as_str()
        } else {
            host
        }
    } else {
        host
    };

    let mut t = Target {
        kind: String::new(),
        host: String::new(),
        port: def,
    };
    if !port.is_empty() {
        let Ok(n) = port.parse::<i64>() else {
            return (Target::default(), false);
        };
        if !(1..=65535).contains(&n) {
            return (Target::default(), false);
        }
        t.port = n;
    }
    let Some((kind, norm_host)) = normalize_host(host_ref, true) else {
        return (Target::default(), false);
    };
    t.kind = kind.to_string();
    t.host = norm_host;
    (t, true)
}

/// `normalizeHost`: returns the kind and canonical form of a host.
pub fn normalize_host(raw: &str, numeric: bool) -> Option<(&'static str, String)> {
    let lowered = raw.trim().to_lowercase();
    if lowered.ends_with("..") {
        return None;
    }
    let had_ascii_dot = lowered.ends_with('.');
    let h = lowered.strip_suffix('.').unwrap_or(&lowered);
    if h.is_empty() {
        return None;
    }
    if h.contains('/') {
        let masked = parse_netip_prefix_masked(h)?;
        return Some((TARGET_CIDR, masked));
    }
    if let Some(addr) = parse_netip_addr(h) {
        return Some((TARGET_IP, format_netip_addr(unmap_ip(addr))));
    }
    if numeric && let Some(v4) = parse_ipv4_forms(h) {
        return Some((TARGET_IP, v4.to_string()));
    }
    // IDNA MapForLookup + BidiRule without strict underscore rejection:
    // `idna::domain_to_ascii` runs UTS #46 with `AsciiDenyList::EMPTY`,
    // `Hyphens::Allow`, `DnsLength::Ignore`, and Bidi checks.
    let mapped = idna::domain_to_ascii(h).ok()?;
    if mapped.is_empty() {
        return None;
    }
    // Strip at most one trailing ASCII dot produced by Unicode dot folding (e.g., U+3002 `。`)
    // if no ASCII trailing dot was already stripped above, then re-check IP literals.
    let final_host = if had_ascii_dot {
        mapped.as_str()
    } else {
        mapped.strip_suffix('.').unwrap_or(&mapped)
    };
    if final_host.is_empty() {
        return None;
    }
    if let Some(addr) = parse_netip_addr(final_host) {
        return Some((TARGET_IP, format_netip_addr(unmap_ip(addr))));
    }
    if numeric && let Some(v4) = parse_ipv4_forms(final_host) {
        return Some((TARGET_IP, v4.to_string()));
    }
    if !valid_hostname(final_host) {
        return None;
    }
    Some((TARGET_DOMAIN, final_host.to_string()))
}

/// `parseIPv4Forms`: reads `inet_aton`-style IPv4 addresses (1–4 parts,
/// decimal, `0x` hex, or leading-`0` octal).
pub fn parse_ipv4_forms(s: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut v: u64 = 0;
    for (n, &raw_p) in parts.iter().enumerate() {
        let (p, base) = if let Some(hex) = raw_p.strip_prefix("0x") {
            (hex, 16)
        } else if raw_p.len() > 1 && raw_p.starts_with('0') {
            (&raw_p[1..], 8)
        } else {
            (raw_p, 10)
        };
        // `from_str_radix` takes a leading `+`; an address part never carries a sign.
        if p.starts_with('+') {
            return None;
        }
        let x = u64::from(u32::from_str_radix(p, base).ok()?);
        if n < parts.len() - 1 {
            if x > 255 {
                return None;
            }
            v = (v << 8) | x;
            continue;
        }
        let rest = 8 * (4 - n);
        let limit: u64 = 1u64 << rest;
        if x >= limit {
            return None;
        }
        v = (v << rest) | x;
    }
    Some(Ipv4Addr::new(
        (v >> 24) as u8,
        (v >> 16) as u8,
        (v >> 8) as u8,
        v as u8,
    ))
}

/// `validHostname`: reports whether `h` is a plain DNS name (letters, digits,
/// hyphen, underscore; no leading/trailing hyphen per label).
pub fn valid_hostname(h: &str) -> bool {
    if h.len() > 253 {
        return false;
    }
    for label in h.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        {
            return false;
        }
    }
    true
}

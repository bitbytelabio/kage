//! `host:port` addresses: splitting, joining, and reading them (or a URL) as a [`Target`].

use crate::target::{TARGET_CIDR, Target, normalize_host};

/// An unusable network address (`address <addr>: <reason>`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}{problem}", addr_prefix(.addr))]
pub struct AddrError {
    pub problem: AddrProblem,
    /// The address, or the addresses tried; empty when there were none.
    pub addr: String,
}

fn addr_prefix(addr: &str) -> String {
    if addr.is_empty() {
        String::new()
    } else {
        format!("address {addr}: ")
    }
}

/// What is wrong with an [`AddrError`] address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddrProblem {
    #[error("missing port in address")]
    MissingPort,
    #[error("missing ']' in address")]
    MissingBracket,
    #[error("too many colons in address")]
    TooManyColons,
    #[error("unexpected '[' in address")]
    UnexpectedOpenBracket,
    #[error("unexpected ']' in address")]
    UnexpectedCloseBracket,
    #[error("no suitable address found")]
    NoSuitableAddress,
    #[error("no IPv4 address found")]
    NoIpv4Address,
}

/// Why the destination of a connection, a datagram or a URL cannot be read; the text
/// enters gate reasons.
#[derive(Debug, thiserror::Error)]
pub enum TargetAddrError {
    #[error("network {0:?} is not tcp")]
    NotTcp(String),
    #[error("network {0:?} is not udp")]
    NotUdp(String),
    #[error(transparent)]
    Addr(#[from] AddrError),
    #[error("host {0:?}")]
    Host(String),
    #[error("port {0:?}")]
    Port(String),
    #[error(transparent)]
    Url(#[from] url::ParseError),
    #[error("no host")]
    NoHost,
}

/// Splits `host:port` or `[host]:port` into host and port.
pub fn split_host_port(hostport: &str) -> Result<(&str, &str), AddrError> {
    let addr_err = |problem: AddrProblem| AddrError {
        problem,
        addr: hostport.to_string(),
    };
    let Some(i) = hostport.rfind(':') else {
        return Err(addr_err(AddrProblem::MissingPort));
    };
    let (host, j, k) = if let Some(rest) = hostport.strip_prefix('[') {
        let Some(end_rel) = rest.find(']') else {
            return Err(addr_err(AddrProblem::MissingBracket));
        };
        let end = end_rel + 1;
        if end + 1 == hostport.len() {
            return Err(addr_err(AddrProblem::MissingPort));
        } else if end + 1 == i {
            // Expected ']:'
        } else {
            if hostport.as_bytes()[end + 1] == b':' {
                return Err(addr_err(AddrProblem::TooManyColons));
            }
            return Err(addr_err(AddrProblem::MissingPort));
        }
        (&hostport[1..end], 1usize, end + 1)
    } else {
        let h = &hostport[..i];
        if h.contains(':') {
            return Err(addr_err(AddrProblem::TooManyColons));
        }
        (h, 0usize, 0usize)
    };
    if hostport[j..].contains('[') {
        return Err(addr_err(AddrProblem::UnexpectedOpenBracket));
    }
    if hostport[k..].contains(']') {
        return Err(addr_err(AddrProblem::UnexpectedCloseBracket));
    }
    let port = &hostport[i + 1..];
    Ok((host, port))
}

pub fn addr_target(network: &str, addr: &str) -> Result<Target, TargetAddrError> {
    match network {
        "tcp" | "tcp4" | "tcp6" => parse_target_addr(addr),
        _ => Err(TargetAddrError::NotTcp(network.to_string())),
    }
}

pub fn addr_target_udp(network: &str, addr: &str) -> Result<Target, TargetAddrError> {
    match network {
        "udp" | "udp4" | "udp6" => parse_target_addr(addr),
        _ => Err(TargetAddrError::NotUdp(network.to_string())),
    }
}

fn parse_target_addr(addr: &str) -> Result<Target, TargetAddrError> {
    let (host, port) = split_host_port(addr)?;
    let Some((kind, h)) = normalize_host(host, true) else {
        return Err(TargetAddrError::Host(host.to_string()));
    };
    if kind == TARGET_CIDR {
        return Err(TargetAddrError::Host(host.to_string()));
    }
    let p = match port.parse::<i64>() {
        Ok(n) if (1..=65535).contains(&n) => n,
        _ => return Err(TargetAddrError::Port(port.to_string())),
    };
    Ok(Target {
        kind: kind.to_string(),
        host: h,
        port: p,
    })
}

/// Formats `host:port` (bracketing IPv6).
pub fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Reads the target of the absolute URL `raw`: its host and its port, or the scheme's
/// default port (0 for a scheme without one).
pub fn url_target(raw: &str) -> Result<Target, TargetAddrError> {
    let u = url::Url::parse(raw)?;
    let name = match u.host() {
        Some(url::Host::Domain(d)) if !d.is_empty() => d.to_owned(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        _ => return Err(TargetAddrError::NoHost),
    };
    let Some((kind, host)) = normalize_host(&name, true) else {
        return Err(TargetAddrError::Host(name));
    };
    let port = match u.port_or_known_default() {
        Some(0) => return Err(TargetAddrError::Port("0".to_string())),
        Some(p) => i64::from(p),
        None => 0,
    };
    Ok(Target {
        kind: kind.to_string(),
        host,
        port,
    })
}

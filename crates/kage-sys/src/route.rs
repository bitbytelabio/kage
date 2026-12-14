//! The default IPv4 interface (macOS), and binding sockets to it with `IP_BOUND_IF` so their
//! traffic leaves through it even when a route sends the destination into a TUN device.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use nix::libc;

fn is_routable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local()
}

/// Index of the interface that owns this host's default-route IPv4 source address, or the
/// first active non-loopback non-TUN IPv4 interface in airgapped/private labs.
///
/// # Errors
///
/// No usable IPv4 interface.
pub fn default_ipv4_ifindex() -> io::Result<NonZeroU32> {
    default_ipv4_ifindex_excluding(None)
}

/// Like [`default_ipv4_ifindex`], skipping `exclude_iface` (e.g. kage's own `utunN` device)
/// when looking up or refreshing the outbound interface.
///
/// # Errors
///
/// No usable IPv4 interface outside `exclude_iface`.
pub fn default_ipv4_ifindex_excluding(exclude_iface: Option<&str>) -> io::Result<NonZeroU32> {
    let ifaces: Vec<_> = nix::ifaddrs::getifaddrs()
        .map_err(io::Error::from)?
        .collect();
    let ifindex_of = |name: &str| -> Option<NonZeroU32> {
        if exclude_iface.is_some_and(|ex| ex == name) {
            return None;
        }
        nix::net::if_::if_nametoindex(name)
            .ok()
            .and_then(NonZeroU32::new)
    };
    // Probe a public route first, then common private/link-local targets for airgapped labs.
    for target in ["1.1.1.1:53", "10.255.255.1:53", "192.168.0.1:53"] {
        if let Ok(probe) = std::net::UdpSocket::bind("0.0.0.0:0")
            && probe.connect(target).is_ok()
            && let Ok(SocketAddr::V4(local)) = probe.local_addr()
        {
            let ip = *local.ip();
            for ifa in &ifaces {
                let owns = ifa
                    .address
                    .as_ref()
                    .and_then(|a| a.as_sockaddr_in())
                    .is_some_and(|a| IpAddr::V4(a.ip()) == IpAddr::V4(ip));
                if owns && let Some(idx) = ifindex_of(ifa.interface_name.as_str()) {
                    return Ok(idx);
                }
            }
        }
    }
    // Fallback: first UP, RUNNING, physical-looking interface with a routable IPv4 address
    // (not a tunnel, loopback, bridge, AirDrop/peer-to-peer or Apple internal link).
    for ifa in &ifaces {
        let name = ifa.interface_name.as_str();
        if [
            "utun", "lo", "bridge", "awdl", "llw", "anpi", "ap", "gif", "stf", "ipsec", "vmenet",
        ]
        .iter()
        .any(|p| name.starts_with(p))
        {
            continue;
        }
        let flags = ifa.flags;
        let active = flags.contains(nix::net::if_::InterfaceFlags::IFF_UP)
            && flags.contains(nix::net::if_::InterfaceFlags::IFF_RUNNING)
            && !flags.contains(nix::net::if_::InterfaceFlags::IFF_LOOPBACK);
        let has_v4 = ifa
            .address
            .as_ref()
            .and_then(|a| a.as_sockaddr_in())
            .is_some_and(|a| is_routable_ipv4(a.ip()));
        if active
            && has_v4
            && let Some(idx) = ifindex_of(name)
        {
            return Ok(idx);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no active IPv4 outbound interface found",
    ))
}

/// Whether interface `idx` is still up and running with a routable IPv4 address (the one an
/// earlier lookup chose can stay chosen).
#[must_use]
pub fn ifindex_usable(idx: NonZeroU32) -> bool {
    let Ok(ifaces) = nix::ifaddrs::getifaddrs() else {
        return false;
    };
    ifaces.into_iter().any(|ifa| {
        let flags = ifa.flags;
        nix::net::if_::if_nametoindex(ifa.interface_name.as_str()).ok() == Some(idx.get())
            && flags.contains(nix::net::if_::InterfaceFlags::IFF_UP)
            && flags.contains(nix::net::if_::InterfaceFlags::IFF_RUNNING)
            && ifa
                .address
                .as_ref()
                .and_then(|a| a.as_sockaddr_in())
                .is_some_and(|a| is_routable_ipv4(a.ip()))
    })
}

/// Binds an IPv4 socket's traffic to interface `idx` (`IP_BOUND_IF`).
///
/// # Errors
///
/// The `setsockopt` error.
pub fn bind_ipv4_to_ifindex(fd: BorrowedFd<'_>, idx: NonZeroU32) -> io::Result<()> {
    let value: u32 = idx.get();
    // SAFETY: `fd` is a borrowed, open descriptor for the whole call; the option value points
    // to the live local `value`, and its exact size is passed as the option length.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&raw const value).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;

    use super::*;

    #[test]
    fn routable_ipv4_rejects_loopback_unspecified_and_link_local() {
        assert!(!is_routable_ipv4(Ipv4Addr::LOCALHOST));
        assert!(!is_routable_ipv4(Ipv4Addr::new(127, 1, 2, 3)));
        assert!(!is_routable_ipv4(Ipv4Addr::UNSPECIFIED));
        assert!(!is_routable_ipv4(Ipv4Addr::new(169, 254, 0, 1)));
        assert!(!is_routable_ipv4(Ipv4Addr::new(169, 254, 255, 254)));
        assert!(is_routable_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_routable_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_routable_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(is_routable_ipv4(Ipv4Addr::new(1, 1, 1, 1)));

        if let Ok(lo) = nix::net::if_::if_nametoindex("lo0")
            && let Some(idx) = NonZeroU32::new(lo)
        {
            assert!(!ifindex_usable(idx));
        }
    }

    #[test]
    fn binds_a_socket_to_the_default_interface() {
        // Offline hosts have no default route: nothing to check there.
        let Ok(idx) = default_ipv4_ifindex() else {
            return;
        };
        let s = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
        bind_ipv4_to_ifindex(s.as_fd(), idx).expect("IP_BOUND_IF");
    }
}

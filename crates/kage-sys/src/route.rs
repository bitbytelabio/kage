//! The default IPv4 interface (macOS), and binding sockets to it with `IP_BOUND_IF` so their
//! traffic leaves through it even when a route sends the destination into a TUN device.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd as _, BorrowedFd};

use nix::libc;

/// Index of the interface that owns this host's default-route IPv4 source address.
///
/// # Errors
///
/// No IPv4 default route, or no interface holding its source address.
pub fn default_ipv4_ifindex() -> io::Result<NonZeroU32> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
    // A UDP connect only picks the route and source address; nothing is sent.
    probe.connect("1.1.1.1:53")?;
    let SocketAddr::V4(local) = probe.local_addr()? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no IPv4 source address",
        ));
    };
    let ip = *local.ip();
    for ifa in nix::ifaddrs::getifaddrs().map_err(io::Error::from)? {
        let owns = ifa
            .address
            .as_ref()
            .and_then(|a| a.as_sockaddr_in())
            .is_some_and(|a| IpAddr::V4(a.ip()) == IpAddr::V4(ip));
        if owns {
            let idx = nix::net::if_::if_nametoindex(ifa.interface_name.as_str())
                .map_err(io::Error::from)?;
            return NonZeroU32::new(idx)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "interface index 0"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no interface owns {ip}"),
    ))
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
    fn binds_a_socket_to_the_default_interface() {
        // Offline hosts have no default route: nothing to check there.
        let Ok(idx) = default_ipv4_ifindex() else {
            return;
        };
        let s = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
        bind_ipv4_to_ifindex(s.as_fd(), idx).expect("IP_BOUND_IF");
    }
}

//! pf (macOS) state lookup: where a connection redirected by an `rdr` rule was going.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd as _;

/// `struct pfioc_natlook` of xnu's `bsd/net/pfvar.h`: addresses are `struct pf_addr`
/// (16 bytes), ports `union pf_state_xport` (4 bytes, the port first, network order).
#[repr(C)]
#[derive(Debug, Default)]
struct PfiocNatlook {
    saddr: [u8; 16],
    daddr: [u8; 16],
    rsaddr: [u8; 16],
    rdaddr: [u8; 16],
    sxport: [u8; 4],
    dxport: [u8; 4],
    rsxport: [u8; 4],
    rdxport: [u8; 4],
    af: u8,
    proto: u8,
    proto_variant: u8,
    direction: u8,
}

const _: () = assert!(size_of::<PfiocNatlook>() == 84);

const AF_INET: u8 = 2;
const IPPROTO_TCP: u8 = 6;
const PF_OUT: u8 = 2;

nix::ioctl_readwrite!(diocnatlook, b'D', 23, PfiocNatlook);

/// Checks that `/dev/pf` can be opened, as [`natlook`] does for every connection.
///
/// # Errors
///
/// `PermissionDenied` when `/dev/pf` cannot be read (it needs root), else the open's error.
pub fn probe() -> io::Result<()> {
    open_pf().map(drop)
}

fn open_pf() -> io::Result<std::fs::File> {
    std::fs::File::open("/dev/pf").map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reading /dev/pf needs root",
        ),
        _ => e,
    })
}

/// The original destination of the TCP connection from `client` to `local` (the listener's
/// side), as pf's redirect state recorded it.
///
/// # Errors
///
/// `NotFound` without pf state for the connection (no `rdr` rule matched it),
/// `PermissionDenied` when `/dev/pf` cannot be read (it needs root), else the ioctl's error.
pub fn natlook(client: SocketAddrV4, local: SocketAddrV4) -> io::Result<SocketAddrV4> {
    let dev = open_pf()?;
    let mut nl = PfiocNatlook {
        af: AF_INET,
        proto: IPPROTO_TCP,
        direction: PF_OUT,
        ..PfiocNatlook::default()
    };
    nl.saddr[..4].copy_from_slice(&client.ip().octets());
    nl.sxport[..2].copy_from_slice(&client.port().to_be_bytes());
    nl.daddr[..4].copy_from_slice(&local.ip().octets());
    nl.dxport[..2].copy_from_slice(&local.port().to_be_bytes());
    // SAFETY: `dev` is an open descriptor of /dev/pf for the whole call, and `nl` is a live,
    // exclusively borrowed `pfioc_natlook` with xnu's layout (size checked above), which is
    // what DIOCNATLOOK reads and writes.
    let res = unsafe { diocnatlook(dev.as_raw_fd(), &mut nl) };
    match res {
        Ok(_) => Ok(SocketAddrV4::new(
            Ipv4Addr::new(nl.rdaddr[0], nl.rdaddr[1], nl.rdaddr[2], nl.rdaddr[3]),
            u16::from_be_bytes([nl.rdxport[0], nl.rdxport[1]]),
        )),
        Err(nix::errno::Errno::ENOENT) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no pf state for this connection (is the rdr rule loaded?)",
        )),
        Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reading /dev/pf needs root",
        )),
        Err(e) => Err(io::Error::from(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natlook_layout_matches_xnu() {
        assert_eq!(size_of::<PfiocNatlook>(), 84);
        assert_eq!(std::mem::offset_of!(PfiocNatlook, sxport), 64);
        assert_eq!(std::mem::offset_of!(PfiocNatlook, af), 80);
        assert_eq!(std::mem::offset_of!(PfiocNatlook, direction), 83);
    }
}

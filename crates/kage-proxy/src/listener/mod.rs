//! Proxy listeners beside the MITM proxy (Burp "Proxy listeners"): SOCKS5 (TCP and UDP),
//! transparent TCP and UDP, reverse QUIC, WireGuard (mobile devices), and raw stream capture.

pub(crate) mod dns;
#[cfg(target_os = "linux")]
pub(crate) mod local;
pub(crate) mod netstack;
pub(crate) mod quic_reverse;
pub(crate) mod raw_tcp;
pub(crate) mod raw_udp;
pub(crate) mod socks5;
pub(crate) mod socks5_udp;
pub(crate) mod tcp_reverse;
pub(crate) mod transparent;
pub(crate) mod transparent_udp;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod tun;
pub(crate) mod wireguard;

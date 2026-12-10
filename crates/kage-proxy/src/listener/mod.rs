//! Proxy listeners beside the MITM proxy (Burp "Proxy listeners"): SOCKS5 (TCP and UDP),
//! transparent TCP and UDP, reverse QUIC, WireGuard (mobile devices), and raw stream capture.

pub(crate) mod dns;
pub(crate) mod quic_reverse;
pub(crate) mod raw_tcp;
pub(crate) mod raw_udp;
pub(crate) mod socks5;
pub(crate) mod socks5_udp;
pub(crate) mod transparent;
pub(crate) mod transparent_udp;
pub(crate) mod wireguard;

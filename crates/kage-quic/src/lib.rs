//! QUIC and HTTP/3 for kage: RFC 9001 packet protection usable by any quinn crypto backend,
//! client-Initial decryption (to read a ClientHello before deciding to intercept), an ordered
//! transport-parameter codec, a channel-backed UDP socket, and an HTTP/3 client/server with a
//! QPACK codec whose connection start can mirror a browser.

#![forbid(unsafe_code)]

pub mod h3;
pub mod qpack;
pub mod quic;
#[cfg(feature = "testing")]
pub mod testing;
pub mod varint;

pub use quinn;

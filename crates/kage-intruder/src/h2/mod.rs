//! A minimal HTTP/2 client codec: frames, a stateless HPACK encoder, and HTTP/1 translation.

pub(crate) mod frame;
pub(crate) mod hpack;
pub(crate) mod translate;

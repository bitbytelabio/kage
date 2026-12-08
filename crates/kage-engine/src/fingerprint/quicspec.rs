//! The QUIC-level part of a client fingerprint: version, connection id lengths, the size of the
//! first datagram and the transport parameters in wire order.

use kage_quic::quic::ClientInitial;
use kage_quic::quic::tp::{TpEntry, parse_tp};
use serde::{Deserialize, Serialize};

use super::hello::HelloSpec;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub(crate) struct QuicSpec {
    pub version: u32,
    pub dcid_len: u8,
    pub scid_len: u8,
    pub initial_datagram_size: u16,
    pub transport_params: Vec<TpEntry>,
}

impl QuicSpec {
    /// From a decrypted client first flight and its parsed hello; `None` without transport
    /// parameters (not a QUIC hello).
    pub(crate) fn from_initial(ci: &ClientInitial, hello: &HelloSpec) -> Option<Self> {
        let transport_params = parse_tp(hello.quic_transport_params.as_deref()?)?;
        Some(Self {
            version: ci.version.as_u32(),
            dcid_len: u8::try_from(ci.dcid.len()).ok()?,
            scid_len: u8::try_from(ci.scid.len()).ok()?,
            initial_datagram_size: ci.first_datagram_len,
            transport_params,
        })
    }

    /// Transport parameter `id` as an integer.
    pub(crate) fn int(&self, id: u64) -> Option<u64> {
        self.transport_params
            .iter()
            .find(|e| e.id == id)
            .and_then(TpEntry::int)
    }

    pub(crate) fn has(&self, id: u64) -> bool {
        self.transport_params.iter().any(|e| e.id == id)
    }
}

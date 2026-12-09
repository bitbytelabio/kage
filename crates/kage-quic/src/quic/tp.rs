//! QUIC transport parameter TLV codec (RFC 9000 §18) that keeps wire order and unknown ids.

use serde::{Deserialize, Serialize};

use crate::varint;

pub const ORIGINAL_DCID: u64 = 0x00;
pub const MAX_IDLE: u64 = 0x01;
pub const RESET_TOKEN: u64 = 0x02;
pub const MAX_UDP_PAYLOAD: u64 = 0x03;
pub const INITIAL_MAX_DATA: u64 = 0x04;
pub const MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
pub const MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
pub const MAX_STREAM_DATA_UNI: u64 = 0x07;
pub const MAX_STREAMS_BIDI: u64 = 0x08;
pub const MAX_STREAMS_UNI: u64 = 0x09;
pub const ACK_DELAY_EXP: u64 = 0x0a;
pub const MAX_ACK_DELAY: u64 = 0x0b;
pub const DISABLE_MIGRATION: u64 = 0x0c;
pub const ACTIVE_CID_LIMIT: u64 = 0x0e;
pub const INITIAL_SCID: u64 = 0x0f;
pub const VERSION_INFORMATION: u64 = 0x11;
pub const MAX_DATAGRAM_FRAME: u64 = 0x20;
pub const GREASE_QUIC_BIT: u64 = 0x2ab2;
/// `min_ack_delay` from the ACK frequency extension (draft-07 code point quinn uses).
pub const MIN_ACK_DELAY: u64 = 0xff04_de1b;

/// One transport parameter as it appeared on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpEntry {
    pub id: u64,
    #[serde(with = "hex")]
    pub value: Vec<u8>,
}

impl TpEntry {
    /// The value decoded as a varint, for integer parameters.
    pub fn int(&self) -> Option<u64> {
        let mut v = &self.value[..];
        let n = varint::take(&mut v)?;
        v.is_empty().then_some(n)
    }
}

/// Parses a transport parameter list in wire order; `None` when malformed.
pub fn parse_tp(mut bytes: &[u8]) -> Option<Vec<TpEntry>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let id = varint::take(&mut bytes)?;
        let len = usize::try_from(varint::take(&mut bytes)?).ok()?;
        let value = bytes.get(..len)?.to_vec();
        bytes = &bytes[len..];
        out.push(TpEntry { id, value });
    }
    Some(out)
}

/// Encodes entries in the given order.
pub fn encode_tp(entries: &[TpEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        varint::put(&mut out, e.id);
        varint::put(&mut out, e.value.len() as u64);
        out.extend_from_slice(&e.value);
    }
    out
}

/// Reserved (GREASE) transport parameter ids are `31 * N + 27`.
pub fn is_grease_tp(id: u64) -> bool {
    id % 31 == 27
}

/// A fresh reserved transport parameter id, spread over the whole varint range like
/// Chrome's (so it usually takes 8 bytes on the wire).
pub fn random_grease_tp_id() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS random source");
    31 * (u64::from_be_bytes(b) % ((crate::varint::MAX - 27) / 31)) + 27
}

/// Reserved (GREASE) QUIC versions are `0x?a?a?a?a`.
pub fn is_grease_version(v: u32) -> bool {
    v & 0x0f0f_0f0f == 0x0a0a_0a0a
}

/// A fresh reserved QUIC version.
pub fn random_grease_version() -> u32 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("OS random source");
    (u32::from_be_bytes(b) & 0xf0f0_f0f0) | 0x0a0a_0a0a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_keeps_order() {
        let entries = vec![
            TpEntry {
                id: INITIAL_SCID,
                value: vec![],
            },
            TpEntry {
                id: MAX_IDLE,
                value: vec![0x80, 0x00, 0x75, 0x30],
            },
            TpEntry {
                id: 0x1a2a3a4a5a,
                value: vec![1, 2, 3],
            },
        ];
        let raw = encode_tp(&entries);
        assert_eq!(parse_tp(&raw), Some(entries.clone()));
        assert_eq!(entries[1].int(), Some(30_000));
        assert!(parse_tp(&raw[..raw.len() - 1]).is_none());
        for _ in 0..32 {
            let id = random_grease_tp_id();
            assert!(is_grease_tp(id) && id <= crate::varint::MAX, "{id}");
            assert!(is_grease_version(random_grease_version()));
        }
        assert!(!is_grease_tp(INITIAL_SCID));
    }
}

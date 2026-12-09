//! Decrypts a client's first flight (Initial packets) to recover its TLS ClientHello without
//! terminating the connection, so the caller can decide to intercept or relay it.

use std::collections::BTreeMap;

use bytes::BytesMut;
use quinn::crypto::{HeaderKey as _, PacketKey as _};

use super::keys::{self, Aead, HeaderKey, PacketKey, QuicVersion};
use crate::varint;

const MAX_DATAGRAMS: usize = 16;
const MAX_CRYPTO: u64 = 64 * 1024;
const MIN_INITIAL_DATAGRAM: usize = 1200;

/// The reassembled first flight of a QUIC client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientInitial {
    pub version: QuicVersion,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub first_datagram_len: u16,
    /// The complete TLS handshake message (ClientHello), including its 4-byte header.
    pub client_hello: Vec<u8>,
}

/// Result of feeding one datagram.
#[derive(Debug)]
pub enum InitialStatus {
    NeedMore,
    Complete(ClientInitial),
    /// Not a QUIC v1/v2 client Initial, or the flight broke a limit.
    NotQuic,
}

struct Started {
    version: QuicVersion,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    first_len: u16,
    packet_key: PacketKey,
    header_key: HeaderKey,
    largest_pn: Option<u64>,
}

/// Incremental client-Initial decoder. Feed every datagram the client sends until it reports
/// [`InitialStatus::Complete`] or [`InitialStatus::NotQuic`]; keep the datagrams for replay.
#[derive(Default)]
pub struct InitialParser {
    started: Option<Started>,
    datagrams: usize,
    chunks: BTreeMap<u64, Vec<u8>>,
    contiguous: Vec<u8>,
    done: bool,
}

struct LongHeader<'a> {
    version: u32,
    is_initial: bool,
    dcid: &'a [u8],
    scid: &'a [u8],
    /// Offset of the packet number from the start of the packet.
    pn_offset: usize,
    /// Total packet length (header + payload).
    packet_len: usize,
}

fn parse_long_header(pkt: &[u8]) -> Option<LongHeader<'_>> {
    let first = *pkt.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes(pkt.get(1..5)?.try_into().ok()?);
    let ty = (first & 0x30) >> 4;
    let is_initial = match QuicVersion::from_u32(version) {
        Some(QuicVersion::V1) => ty == 0,
        Some(QuicVersion::V2) => ty == 1,
        None => false,
    };
    let mut pos = 5;
    let dcid_len = usize::from(*pkt.get(pos)?);
    // RFC 9000 §17.2: QUIC v1/v2 connection IDs MUST NOT exceed 20 bytes.
    if QuicVersion::from_u32(version).is_some() && dcid_len > 20 {
        return None;
    }
    pos += 1;
    let dcid = pkt.get(pos..pos + dcid_len)?;
    pos += dcid_len;
    let scid_len = usize::from(*pkt.get(pos)?);
    if QuicVersion::from_u32(version).is_some() && scid_len > 20 {
        return None;
    }
    pos += 1;
    let scid = pkt.get(pos..pos + scid_len)?;
    pos += scid_len;
    let mut rest = pkt.get(pos..)?;
    let before = rest.len();
    if is_initial {
        let token_len = varint::take(&mut rest)?;
        rest = rest.get(usize::try_from(token_len).ok()?..)?;
    }
    let length = varint::take(&mut rest)?;
    let pn_offset = pos + (before - rest.len());
    let packet_len = pn_offset.checked_add(usize::try_from(length).ok()?)?;
    if packet_len > pkt.len() {
        return None;
    }
    Some(LongHeader {
        version,
        is_initial,
        dcid,
        scid,
        pn_offset,
        packet_len,
    })
}

/// RFC 9000 §A.3 packet number decoding.
fn decode_pn(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let win = 1u64 << (pn_len * 8);
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1 << 62) - win {
        candidate + win
    } else if candidate > expected + hwin && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

enum Frames {
    Ok,
    Bad,
}

impl InitialParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds the next client datagram.
    pub fn feed(&mut self, datagram: &[u8]) -> InitialStatus {
        if self.done {
            return InitialStatus::NotQuic;
        }
        self.datagrams += 1;
        if self.datagrams > MAX_DATAGRAMS {
            return self.fail();
        }
        if self.started.is_none() {
            let Some(hdr) = parse_long_header(datagram) else {
                return self.fail();
            };
            let Some(version) = QuicVersion::from_u32(hdr.version) else {
                return self.fail();
            };
            if !hdr.is_initial || datagram.len() < MIN_INITIAL_DATAGRAM || hdr.dcid.len() < 8 {
                return self.fail();
            }
            let secret = keys::client_initial_secret(version, hdr.dcid);
            let (packet_key, header_key) =
                keys::packet_and_header_key(version, Aead::Aes128Gcm, &secret);
            self.started = Some(Started {
                version,
                dcid: hdr.dcid.to_vec(),
                scid: hdr.scid.to_vec(),
                first_len: u16::try_from(datagram.len()).unwrap_or(u16::MAX),
                packet_key,
                header_key,
                largest_pn: None,
            });
        }
        let first = self.datagrams == 1;
        let mut rest = datagram;
        let mut decrypted_any = false;
        while !rest.is_empty() {
            let Some(hdr) = parse_long_header(rest) else {
                break; // short header or garbage: the rest of the datagram is not ours
            };
            let len = hdr.packet_len;
            let started = self.started.as_ref().expect("set above");
            if hdr.is_initial && hdr.version == started.version.as_u32() && hdr.dcid == started.dcid
            {
                match self.open_packet(&rest[..len], hdr.pn_offset) {
                    Some(payload) => {
                        decrypted_any = true;
                        if let Frames::Bad = self.frames(&payload) {
                            return self.fail();
                        }
                    }
                    None if first => return self.fail(),
                    None => {}
                }
            }
            rest = &rest[len..];
        }
        if first && !decrypted_any {
            return self.fail();
        }
        self.status()
    }

    fn fail(&mut self) -> InitialStatus {
        self.done = true;
        InitialStatus::NotQuic
    }

    fn open_packet(&mut self, pkt: &[u8], pn_offset: usize) -> Option<Vec<u8>> {
        let started = self.started.as_mut()?;
        let mut buf = pkt.to_vec();
        if buf.len() < pn_offset + 4 + 16 {
            return None;
        }
        started.header_key.decrypt(pn_offset, &mut buf);
        let pn_len = usize::from(buf[0] & 0x03) + 1;
        let mut truncated = 0u64;
        for b in &buf[pn_offset..pn_offset + pn_len] {
            truncated = (truncated << 8) | u64::from(*b);
        }
        let pn = decode_pn(started.largest_pn, truncated, pn_len);
        let header_len = pn_offset + pn_len;
        let mut payload = BytesMut::from(&buf[header_len..]);
        started
            .packet_key
            .decrypt(pn, &buf[..header_len], &mut payload)
            .ok()?;
        started.largest_pn = Some(started.largest_pn.map_or(pn, |l| l.max(pn)));
        Some(payload.to_vec())
    }

    fn frames(&mut self, mut p: &[u8]) -> Frames {
        while let Some(ty) = varint::take(&mut p) {
            match ty {
                0x00 | 0x01 => {}
                0x02 | 0x03 => {
                    let ok = (|| {
                        varint::take(&mut p)?; // largest acknowledged
                        varint::take(&mut p)?; // delay
                        let ranges = varint::take(&mut p)?;
                        varint::take(&mut p)?; // first range
                        for _ in 0..ranges {
                            varint::take(&mut p)?;
                            varint::take(&mut p)?;
                        }
                        if ty == 0x03 {
                            for _ in 0..3 {
                                varint::take(&mut p)?;
                            }
                        }
                        Some(())
                    })();
                    if ok.is_none() {
                        return Frames::Bad;
                    }
                }
                0x06 => {
                    let (Some(off), Some(len)) = (varint::take(&mut p), varint::take(&mut p))
                    else {
                        return Frames::Bad;
                    };
                    let Some(end) = off.checked_add(len).filter(|e| *e <= MAX_CRYPTO) else {
                        return Frames::Bad;
                    };
                    let Some(data) = p.get(..len as usize) else {
                        return Frames::Bad;
                    };
                    p = &p[len as usize..];
                    if end > self.contiguous.len() as u64
                        && !self
                            .chunks
                            .get(&off)
                            .is_some_and(|existing| existing.len() >= data.len())
                    {
                        self.chunks.insert(off, data.to_vec());
                    }
                }
                _ => return Frames::Bad,
            }
        }
        if !p.is_empty() {
            return Frames::Bad;
        }
        self.assemble();
        Frames::Ok
    }

    fn assemble(&mut self) {
        loop {
            let have = self.contiguous.len() as u64;
            let next = self
                .chunks
                .range(..=have)
                .find(|(off, data)| **off + data.len() as u64 > have)
                .map(|(off, _)| *off);
            let Some(off) = next else { break };
            let data = self.chunks.remove(&off).expect("key just found");
            let skip = (have - off) as usize;
            self.contiguous.extend_from_slice(&data[skip..]);
        }
        let have = self.contiguous.len() as u64;
        self.chunks
            .retain(|off, data| *off + data.len() as u64 > have);
    }

    fn status(&mut self) -> InitialStatus {
        let c = &self.contiguous;
        if c.len() < 4 {
            return InitialStatus::NeedMore;
        }
        if c[0] != 0x01 {
            return self.fail();
        }
        let need = 4 + ((usize::from(c[1]) << 16) | (usize::from(c[2]) << 8) | usize::from(c[3]));
        if c.len() < need {
            return InitialStatus::NeedMore;
        }
        self.done = true;
        let started = self
            .started
            .as_ref()
            .expect("started before any CRYPTO data");
        InitialStatus::Complete(ClientInitial {
            version: started.version,
            dcid: started.dcid.clone(),
            scid: started.scid.clone(),
            first_datagram_len: started.first_len,
            client_hello: c[..need].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pn_decoding_rfc9000_example() {
        assert_eq!(decode_pn(Some(0xa82f30ea), 0x9b32, 2), 0xa82f9b32);
        assert_eq!(decode_pn(None, 2, 4), 2);
    }

    #[test]
    fn random_bytes_are_not_quic() {
        let mut p = InitialParser::new();
        let mut junk = vec![0u8; 1300];
        getrandom::fill(&mut junk).expect("OS random source");
        junk[0] |= 0x80;
        junk[1..5].copy_from_slice(&[0, 0, 0, 1]);
        assert!(matches!(p.feed(&junk), InitialStatus::NotQuic));
        let mut p = InitialParser::new();
        assert!(matches!(p.feed(b"hello"), InitialStatus::NotQuic));
    }

    #[test]
    fn rejects_v1_v2_cid_longer_than_20_bytes() {
        let mut pkt = vec![0u8; 1200];
        pkt[0] = 0xc0; // QUIC v1 Initial long header
        pkt[1..5].copy_from_slice(&1u32.to_be_bytes());
        pkt[5] = 21; // illegal dcid_len > 20
        assert!(parse_long_header(&pkt).is_none());

        pkt[5] = 8;
        pkt[6 + 8] = 21; // illegal scid_len > 20
        assert!(parse_long_header(&pkt).is_none());
    }
}

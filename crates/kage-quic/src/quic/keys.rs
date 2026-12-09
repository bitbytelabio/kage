//! RFC 9001 / RFC 9369 packet protection: initial secrets, packet and header protection keys
//! for quinn, key updates and Retry integrity tags.

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, quic as hp};
use aws_lc_rs::hkdf;
use bytes::BytesMut;
use quinn::Side;
use quinn::crypto::{self, CryptoError, KeyPair, Keys};
use serde::{Deserialize, Serialize};

/// A QUIC version kage can decrypt Initials of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuicVersion {
    V1,
    V2,
}

impl QuicVersion {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0x0000_0001 => Some(Self::V1),
            0x6b33_43cf => Some(Self::V2),
            _ => None,
        }
    }

    pub fn as_u32(self) -> u32 {
        match self {
            Self::V1 => 0x0000_0001,
            Self::V2 => 0x6b33_43cf,
        }
    }

    fn salt(self) -> &'static [u8] {
        match self {
            Self::V1 => &[
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            Self::V2 => &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }

    fn label(self, which: &str) -> String {
        match self {
            Self::V1 => format!("quic {which}"),
            Self::V2 => format!("quicv2 {which}"),
        }
    }

    fn retry_key_nonce(self) -> ([u8; 16], [u8; 12]) {
        match self {
            Self::V1 => (
                [
                    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3,
                    0x68, 0xc8, 0x4e,
                ],
                [
                    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
                ],
            ),
            Self::V2 => (
                [
                    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad,
                    0x7c, 0xcc, 0x92,
                ],
                [
                    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
                ],
            ),
        }
    }
}

/// A TLS 1.3 AEAD usable for QUIC packet protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aead {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20,
}

impl Aead {
    /// From a TLS 1.3 cipher suite id (`0x1301`..=`0x1303`).
    pub fn from_suite(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128Gcm),
            0x1302 => Some(Self::Aes256Gcm),
            0x1303 => Some(Self::ChaCha20),
            _ => None,
        }
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256Gcm => hkdf::HKDF_SHA384,
            _ => hkdf::HKDF_SHA256,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            _ => 32,
        }
    }

    fn secret_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 48,
            _ => 32,
        }
    }

    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::ChaCha20 => &aead::CHACHA20_POLY1305,
        }
    }

    fn hp(self) -> &'static hp::Algorithm {
        match self {
            Self::Aes128Gcm => &hp::AES_128,
            Self::Aes256Gcm => &hp::AES_256,
            Self::ChaCha20 => &hp::CHACHA20,
        }
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1) with an empty context.
fn expand_label(prk: &hkdf::Prk, label: &str, len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let out_len = (len as u16).to_be_bytes();
    let label_len = [full.len() as u8];
    let ctx_len = [0u8];
    let info: [&[u8]; 4] = [&out_len, &label_len, full.as_bytes(), &ctx_len];
    let mut out = vec![0u8; len];
    prk.expand(&info, Len(len))
        .and_then(|okm| okm.fill(&mut out))
        .expect("HKDF output lengths here are at most 48 bytes, far below 255 * hash length");
    out
}

/// AEAD packet protection key (RFC 9001 §5.3).
pub struct PacketKey {
    key: LessSafeKey,
    iv: [u8; 12],
    aead: Aead,
}

impl PacketKey {
    fn new(version: QuicVersion, aead: Aead, secret: &[u8]) -> Self {
        let prk = hkdf::Prk::new_less_safe(aead.hkdf(), secret);
        let key = expand_label(&prk, &version.label("key"), aead.key_len());
        let iv = expand_label(&prk, &version.label("iv"), 12);
        let key = LessSafeKey::new(
            UnboundKey::new(aead.aead(), &key).expect("key length matches the AEAD"),
        );
        let mut iv_arr = [0u8; 12];
        iv_arr.copy_from_slice(&iv);
        Self {
            key,
            iv: iv_arr,
            aead,
        }
    }

    fn nonce(&self, packet: u64) -> Nonce {
        let mut n = self.iv;
        for (dst, b) in n[4..].iter_mut().zip(packet.to_be_bytes()) {
            *dst ^= b;
        }
        Nonce::assume_unique_for_key(n)
    }
}

impl crypto::PacketKey for PacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let tag_at = rest.len() - self.tag_len();
        let (payload, tag_out) = rest.split_at_mut(tag_at);
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), Aad::from(&*header), payload)
            .expect("quinn keeps packets far below the AEAD size limit");
        tag_out.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = self
            .key
            .open_in_place(self.nonce(packet), Aad::from(header), payload.as_mut())
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        match self.aead {
            Aead::ChaCha20 => u64::MAX,
            _ => 1 << 23,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.aead {
            Aead::ChaCha20 => 1 << 36,
            _ => 1 << 52,
        }
    }
}

/// Header protection key (RFC 9001 §5.4).
pub struct HeaderKey(hp::HeaderProtectionKey);

impl HeaderKey {
    fn new(version: QuicVersion, aead: Aead, secret: &[u8]) -> Self {
        let prk = hkdf::Prk::new_less_safe(aead.hkdf(), secret);
        let key = expand_label(&prk, &version.label("hp"), aead.key_len());
        Self(hp::HeaderProtectionKey::new(aead.hp(), &key).expect("key length matches the cipher"))
    }

    fn xor(&self, pn_offset: usize, packet: &mut [u8], masked: bool) {
        let sample_at = pn_offset + 4;
        let Some(sample) = packet.get(sample_at..sample_at + 16) else {
            return;
        };
        let Ok(mask) = self.0.new_mask(sample) else {
            return;
        };
        let bits = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let plain_first = if masked {
            packet[0] ^ (mask[0] & bits)
        } else {
            packet[0]
        };
        let pn_len = usize::from(plain_first & 0x03) + 1;
        packet[0] ^= mask[0] & bits;
        for (b, m) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *b ^= m;
        }
    }
}

impl crypto::HeaderKey for HeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, true);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.xor(pn_offset, packet, false);
    }

    fn sample_size(&self) -> usize {
        16
    }
}

fn initial_secrets(version: QuicVersion, dcid: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, version.salt()).extract(dcid);
    (
        expand_label(&prk, "client in", 32),
        expand_label(&prk, "server in", 32),
    )
}

/// Initial packet protection keys for the client's original destination connection id.
pub fn initial_keys(version: QuicVersion, dcid: &[u8], side: Side) -> Keys {
    let (client, server) = initial_secrets(version, dcid);
    let (local, remote) = match side {
        Side::Client => (client, server),
        Side::Server => (server, client),
    };
    keys_from_secrets(version, Aead::Aes128Gcm, &local, &remote)
}

/// Packet and header keys from raw TLS traffic secrets.
pub fn keys_from_secrets(
    version: QuicVersion,
    aead: Aead,
    local_secret: &[u8],
    remote_secret: &[u8],
) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(HeaderKey::new(version, aead, local_secret)),
            remote: Box::new(HeaderKey::new(version, aead, remote_secret)),
        },
        packet: KeyPair {
            local: Box::new(PacketKey::new(version, aead, local_secret)),
            remote: Box::new(PacketKey::new(version, aead, remote_secret)),
        },
    }
}

/// Packet keys only (no header keys), as a key update needs them.
pub fn packet_keys_from_secrets(
    version: QuicVersion,
    aead: Aead,
    local_secret: &[u8],
    remote_secret: &[u8],
) -> KeyPair<Box<dyn crypto::PacketKey>> {
    KeyPair {
        local: Box::new(PacketKey::new(version, aead, local_secret)),
        remote: Box::new(PacketKey::new(version, aead, remote_secret)),
    }
}

/// Packet keys of one direction, for callers that only decrypt (Initial parsing).
pub(crate) fn packet_and_header_key(
    version: QuicVersion,
    aead: Aead,
    secret: &[u8],
) -> (PacketKey, HeaderKey) {
    (
        PacketKey::new(version, aead, secret),
        HeaderKey::new(version, aead, secret),
    )
}

/// The client's Initial secret for `dcid` (what a server decrypts client Initials with).
pub(crate) fn client_initial_secret(version: QuicVersion, dcid: &[u8]) -> Vec<u8> {
    initial_secrets(version, dcid).0
}

/// The next 1-RTT secret after a key update (RFC 9001 §6.1).
pub fn next_secret(version: QuicVersion, aead: Aead, secret: &[u8]) -> Vec<u8> {
    let prk = hkdf::Prk::new_less_safe(aead.hkdf(), secret);
    expand_label(&prk, &version.label("ku"), aead.secret_len())
}

/// Retry integrity tag (RFC 9001 §5.8) over `packet` (the Retry packet without its tag).
pub fn retry_tag(version: QuicVersion, orig_dcid: &[u8], packet: &[u8]) -> [u8; 16] {
    let (key, nonce) = version.retry_key_nonce();
    let key =
        LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &key).expect("16-byte AES-128 key"));
    let mut aad = Vec::with_capacity(1 + orig_dcid.len() + packet.len());
    aad.push(orig_dcid.len() as u8);
    aad.extend_from_slice(orig_dcid);
    aad.extend_from_slice(packet);
    let tag = key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut [])
        .expect("empty plaintext");
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::crypto::{HeaderKey as _, PacketKey as _};

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).expect("test hex")
    }

    fn derived(version: QuicVersion, aead: Aead, secret: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let prk = hkdf::Prk::new_less_safe(aead.hkdf(), secret);
        (
            expand_label(&prk, &version.label("key"), aead.key_len()),
            expand_label(&prk, &version.label("iv"), 12),
            expand_label(&prk, &version.label("hp"), aead.key_len()),
        )
    }

    #[test]
    fn rfc9001_a1_initial_keys() {
        let dcid = h("8394c8f03e515708");
        let (client, server) = initial_secrets(QuicVersion::V1, &dcid);
        assert_eq!(
            client,
            h("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        assert_eq!(
            server,
            h("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
        );
        let (k, iv, hp) = derived(QuicVersion::V1, Aead::Aes128Gcm, &client);
        assert_eq!(k, h("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(iv, h("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(hp, h("9f50449e04a0e810283a1e9933adedd2"));
        let (k, iv, hp) = derived(QuicVersion::V1, Aead::Aes128Gcm, &server);
        assert_eq!(k, h("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(iv, h("0ac1493ca1905853b0bba03e"));
        assert_eq!(hp, h("c206b8d9b9f0f37644430b490eeaa314"));
    }

    #[test]
    fn rfc9369_v2_initial_keys() {
        let dcid = h("8394c8f03e515708");
        let (client, server) = initial_secrets(QuicVersion::V2, &dcid);
        assert_eq!(
            client,
            h("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b")
        );
        let (k, iv, hp) = derived(QuicVersion::V2, Aead::Aes128Gcm, &client);
        assert_eq!(k, h("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(iv, h("91f73e2351d8fa91660e909f"));
        assert_eq!(hp, h("45b95e15235d6f45a6b19cbcb0294ba9"));
        let (k, iv, hp) = derived(QuicVersion::V2, Aead::Aes128Gcm, &server);
        assert_eq!(k, h("82db637861d55e1d011f19ea71d5d2a7"));
        assert_eq!(iv, h("dd13c276499c0249d3310652"));
        assert_eq!(hp, h("edf6d05c83121201b436e16877593c3a"));
    }

    #[test]
    fn rfc9001_a5_chacha20_short_header() {
        let secret = h("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        let (k, iv, hp) = derived(QuicVersion::V1, Aead::ChaCha20, &secret);
        assert_eq!(
            k,
            h("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
        );
        assert_eq!(iv, h("e0459b3474bdd0e44a41c144"));
        assert_eq!(
            hp,
            h("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
        );
        assert_eq!(
            next_secret(QuicVersion::V1, Aead::ChaCha20, &secret),
            h("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
        );
        let (pk, hk) = packet_and_header_key(QuicVersion::V1, Aead::ChaCha20, &secret);
        let mut packet = h("4200bff4");
        packet.extend_from_slice(b"\x01");
        packet.extend_from_slice(&[0u8; 16]);
        pk.encrypt(654_360_564, &mut packet, 4);
        hk.encrypt(1, &mut packet);
        assert_eq!(packet, h("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));
        hk.decrypt(1, &mut packet);
        assert_eq!(&packet[..4], &h("4200bff4")[..]);
        let mut payload = BytesMut::from(&packet[4..]);
        pk.decrypt(654_360_564, &packet[..4], &mut payload)
            .expect("decrypts");
        assert_eq!(&payload[..], b"\x01");
    }

    #[test]
    fn rfc9001_a4_retry_tag() {
        let packet = h("ff000000010008f067a5502a4262b5746f6b656e");
        assert_eq!(
            retry_tag(QuicVersion::V1, &h("8394c8f03e515708"), &packet).to_vec(),
            h("04a265ba2eff4d829058fb3f0f2496ba")
        );
    }
}

//! TLS ClientHello capture and parsing: the fields an upstream BoringSSL client needs to present
//! the same fingerprint, plus JA4 (FoxIO) for drift checks and tests.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io;
use std::sync::{LazyLock, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::warn;

/// Upper bound for the buffered ClientHello records.
const MAX_HELLO_BYTES: usize = 64 * 1024;

pub(crate) const EXT_SERVER_NAME: u16 = 0x0000;
pub(crate) const EXT_STATUS_REQUEST: u16 = 0x0005;
pub(crate) const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub(crate) const EXT_EC_POINT_FORMATS: u16 = 0x000b;
pub(crate) const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub(crate) const EXT_ALPN: u16 = 0x0010;
pub(crate) const EXT_SCT: u16 = 0x0012;
pub(crate) const EXT_PADDING: u16 = 0x0015;
pub(crate) const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
pub(crate) const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
pub(crate) const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
pub(crate) const EXT_DELEGATED_CREDENTIALS: u16 = 0x0022;
pub(crate) const EXT_SESSION_TICKET: u16 = 0x0023;
pub(crate) const EXT_PRE_SHARED_KEY: u16 = 0x0029;
pub(crate) const EXT_EARLY_DATA: u16 = 0x002a;
pub(crate) const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub(crate) const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
pub(crate) const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
pub(crate) const EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY: u16 = 0xffa5;
pub(crate) const EXT_POST_HANDSHAKE_AUTH: u16 = 0x0031;
pub(crate) const EXT_KEY_SHARE: u16 = 0x0033;
pub(crate) const EXT_ALPS_OLD: u16 = 0x4469;
pub(crate) const EXT_ALPS: u16 = 0x44cd;
pub(crate) const EXT_TRUST_ANCHORS: u16 = 0xca34;
pub(crate) const EXT_ECH: u16 = 0xfe0d;
pub(crate) const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// Extensions the mapping onto BoringSSL knows. Anything else is reported once (drift alarm).
const KNOWN_EXTENSIONS: &[u16] = &[
    EXT_SERVER_NAME,
    EXT_STATUS_REQUEST,
    EXT_SUPPORTED_GROUPS,
    EXT_EC_POINT_FORMATS,
    EXT_SIGNATURE_ALGORITHMS,
    EXT_ALPN,
    EXT_SCT,
    EXT_PADDING,
    EXT_EXTENDED_MASTER_SECRET,
    EXT_COMPRESS_CERTIFICATE,
    EXT_RECORD_SIZE_LIMIT,
    EXT_DELEGATED_CREDENTIALS,
    EXT_SESSION_TICKET,
    EXT_PRE_SHARED_KEY,
    EXT_EARLY_DATA,
    EXT_SUPPORTED_VERSIONS,
    EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_QUIC_TRANSPORT_PARAMETERS,
    EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY,
    EXT_POST_HANDSHAKE_AUTH,
    EXT_KEY_SHARE,
    EXT_ALPS_OLD,
    EXT_ALPS,
    EXT_TRUST_ANCHORS,
    EXT_ECH,
    EXT_RENEGOTIATION_INFO,
];

/// RFC 8701 GREASE value (`0x?a?a` with equal bytes).
pub(crate) fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// Fingerprint-relevant fields of one ClientHello, in wire order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HelloSpec {
    pub legacy_version: u16,
    /// Cipher suites including GREASE and signalling values.
    pub cipher_suites: Vec<u16>,
    /// Extension types including GREASE.
    pub extensions: Vec<u16>,
    pub server_name: Option<String>,
    pub supported_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub supported_versions: Vec<u16>,
    pub alpn: Vec<Vec<u8>>,
    /// ALPS protocols (from 17613 or the old 17513 codepoint).
    pub alps: Vec<Vec<u8>>,
    pub cert_compression: Vec<u16>,
    pub record_size_limit: Option<u16>,
    pub delegated_credentials: Vec<u16>,
    pub psk_modes: Vec<u8>,
    /// `trust_anchors` payload without its outer 16-bit length.
    pub trust_anchors: Option<Vec<u8>>,
    /// Raw QUIC transport parameters extension payload (QUIC hellos only).
    pub quic_transport_params: Option<Vec<u8>>,
}

impl HelloSpec {
    /// Parses the ClientHello carried by `records` (TLS records as read from the client).
    pub(crate) fn parse_records(records: &[u8]) -> Option<Self> {
        Self::parse(&handshake_message(records)?)
    }

    /// Parses a ClientHello handshake message (4-byte handshake header included).
    pub(crate) fn parse(msg: &[u8]) -> Option<Self> {
        let mut r = Reader(msg);
        if r.u8()? != 0x01 {
            return None;
        }
        let body_len = r.u24()?;
        let mut r = Reader(r.take(body_len)?);
        let mut spec = HelloSpec {
            legacy_version: r.u16()?,
            ..Self::default()
        };
        r.take(32)?; // random
        let sid_len = usize::from(r.u8()?);
        r.take(sid_len)?;
        spec.cipher_suites = Reader(r.vec16()?).u16_list()?;
        let comp_len = usize::from(r.u8()?);
        r.take(comp_len)?;
        if r.0.is_empty() {
            return Some(spec); // no extensions (SSLv3-style hello)
        }
        let mut exts = Reader(r.vec16()?);
        while !exts.0.is_empty() {
            let ty = exts.u16()?;
            let data = exts.vec16()?;
            spec.extensions.push(ty);
            spec.parse_extension(ty, data)?;
        }
        Some(spec)
    }

    fn parse_extension(&mut self, ty: u16, data: &[u8]) -> Option<()> {
        let mut r = Reader(data);
        match ty {
            EXT_SERVER_NAME if !data.is_empty() => {
                let mut list = Reader(r.vec16()?);
                while !list.0.is_empty() {
                    let kind = list.u8()?;
                    let name = list.vec16()?;
                    if kind == 0 && self.server_name.is_none() {
                        self.server_name = std::str::from_utf8(name).ok().map(str::to_owned);
                    }
                }
            }
            EXT_SUPPORTED_GROUPS => self.supported_groups = Reader(r.vec16()?).u16_list()?,
            EXT_SIGNATURE_ALGORITHMS => {
                self.signature_algorithms = Reader(r.vec16()?).u16_list()?;
            }
            EXT_SUPPORTED_VERSIONS => {
                let len = usize::from(r.u8()?);
                self.supported_versions = Reader(r.take(len)?).u16_list()?;
            }
            EXT_ALPN => self.alpn = proto_list(r.vec16()?)?,
            EXT_ALPS | EXT_ALPS_OLD => self.alps = proto_list(r.vec16()?)?,
            EXT_KEY_SHARE => {
                let mut list = Reader(r.vec16()?);
                while !list.0.is_empty() {
                    self.key_share_groups.push(list.u16()?);
                    list.vec16()?;
                }
            }
            EXT_COMPRESS_CERTIFICATE => {
                let len = usize::from(r.u8()?);
                self.cert_compression = Reader(r.take(len)?).u16_list()?;
            }
            EXT_RECORD_SIZE_LIMIT => self.record_size_limit = Some(r.u16()?),
            EXT_DELEGATED_CREDENTIALS => {
                self.delegated_credentials = Reader(r.vec16()?).u16_list()?;
            }
            EXT_PSK_KEY_EXCHANGE_MODES => {
                let len = usize::from(r.u8()?);
                self.psk_modes = r.take(len)?.to_vec();
            }
            EXT_TRUST_ANCHORS => self.trust_anchors = Some(r.vec16()?.to_vec()),
            EXT_QUIC_TRANSPORT_PARAMETERS | EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY => {
                self.quic_transport_params = Some(data.to_vec());
            }
            _ => {}
        }
        Some(())
    }

    pub(crate) fn has_extension(&self, ty: u16) -> bool {
        self.extensions.contains(&ty)
    }

    /// Whether the client sends GREASE values (BoringSSL / Chromium family).
    pub(crate) fn uses_grease(&self) -> bool {
        self.cipher_suites.iter().any(|&c| is_grease(c))
            || self.extensions.iter().any(|&e| is_grease(e))
    }

    /// Highest offered protocol version (supported_versions, else legacy_version).
    pub(crate) fn max_version(&self) -> u16 {
        self.supported_versions
            .iter()
            .copied()
            .filter(|&v| !is_grease(v))
            .max()
            .unwrap_or(self.legacy_version)
    }

    /// Lowest offered protocol version.
    pub(crate) fn min_version(&self) -> u16 {
        self.supported_versions
            .iter()
            .copied()
            .filter(|&v| !is_grease(v))
            .min()
            .unwrap_or(self.legacy_version)
    }

    /// Logs extension types this mapping does not know, once per value per process.
    pub(crate) fn report_unknown(&self) {
        static SEEN: LazyLock<Mutex<HashSet<u16>>> = LazyLock::new(Mutex::default);
        let unknown: Vec<u16> = self
            .extensions
            .iter()
            .copied()
            .filter(|&e| !is_grease(e) && !KNOWN_EXTENSIONS.contains(&e))
            .collect();
        if unknown.is_empty() {
            return;
        }
        let mut seen = SEEN
            .lock()
            .expect("drift-alarm set is only touched by insert");
        for ext in unknown {
            if seen.insert(ext) {
                warn!(
                    extension = ext,
                    sni = self.server_name.as_deref().unwrap_or(""),
                    ja4 = %self.ja4(),
                    "client hello carries an extension the upstream fingerprint mirror does not \
                     reproduce"
                );
            }
        }
    }

    /// FoxIO JA4 (TCP) of this hello.
    pub(crate) fn ja4(&self) -> String {
        self.ja4_with('t')
    }

    /// FoxIO JA4 (QUIC, `q` prefix) of this hello.
    pub(crate) fn ja4_quic(&self) -> String {
        self.ja4_with('q')
    }

    /// FoxIO JA4 with the transport prefix `transport` (`t` TCP, `q` QUIC, `d` DTLS).
    pub(crate) fn ja4_with(&self, transport: char) -> String {
        let version = match self.max_version() {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            0x0002 => "s2",
            0xfeff => "d1",
            0xfefd => "d2",
            0xfefc => "d3",
            _ => "00",
        };
        let sni = if self.has_extension(EXT_SERVER_NAME) {
            'd'
        } else {
            'i'
        };
        let mut ciphers: Vec<u16> = self
            .cipher_suites
            .iter()
            .copied()
            .filter(|&c| !is_grease(c))
            .collect();
        let exts: Vec<u16> = self
            .extensions
            .iter()
            .copied()
            .filter(|&e| !is_grease(e))
            .collect();
        let alpn = match self.alpn.first().filter(|p| !p.is_empty()) {
            None => "00".to_owned(),
            Some(p) => {
                let (first, last) = (p[0], p[p.len() - 1]);
                if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                    format!("{}{}", char::from(first), char::from(last))
                } else {
                    let hex = hex_bytes(p);
                    let hex = hex.as_bytes();
                    format!("{}{}", char::from(hex[0]), char::from(hex[hex.len() - 1]))
                }
            }
        };
        ciphers.sort_unstable();
        let mut sorted_exts: Vec<u16> = exts
            .iter()
            .copied()
            .filter(|&e| e != EXT_SERVER_NAME && e != EXT_ALPN)
            .collect();
        sorted_exts.sort_unstable();
        let mut c_input = hex_list(&sorted_exts);
        let sigalgs: Vec<u16> = self
            .signature_algorithms
            .iter()
            .copied()
            .filter(|&s| !is_grease(s))
            .collect();
        if !sigalgs.is_empty() {
            c_input.push('_');
            c_input.push_str(&hex_list(&sigalgs));
        }
        let ja4_b = if ciphers.is_empty() {
            "000000000000".to_owned()
        } else {
            sha256_12(&hex_list(&ciphers))
        };
        let ja4_c = if exts.is_empty() {
            "000000000000".to_owned()
        } else {
            sha256_12(&c_input)
        };
        format!(
            "{transport}{version}{sni}{:02}{:02}{alpn}_{ja4_b}_{ja4_c}",
            ciphers.len().min(99),
            exts.len().min(99)
        )
    }

    /// Canonical text of the fields that describe the client configuration, without
    /// per-connection randomness: GREASE values collapse to `0x0a0a`, extensions are sorted
    /// (Chrome permutes them) and padding is left out. The SNI value is excluded; its presence
    /// is in the extension list.
    pub(crate) fn identity(&self) -> String {
        fn g(list: &[u16]) -> String {
            let norm: Vec<u16> = list
                .iter()
                .map(|&v| if is_grease(v) { 0x0a0a } else { v })
                .collect();
            hex_list(&norm)
        }
        fn protos(list: &[Vec<u8>]) -> String {
            list.iter()
                .map(|p| hex_bytes(p))
                .collect::<Vec<_>>()
                .join(",")
        }
        let mut exts: Vec<u16> = self
            .extensions
            .iter()
            .copied()
            .filter(|&e| e != EXT_PADDING)
            .map(|e| if is_grease(e) { 0x0a0a } else { e })
            .collect();
        exts.sort_unstable();
        format!(
            "v{:04x}|c{}|e{}|g{}|k{}|s{}|sv{}|a{}|al{}|cc{}|r{}|dc{}|p{}|ta{}",
            self.legacy_version,
            g(&self.cipher_suites),
            hex_list(&exts),
            g(&self.supported_groups),
            g(&self.key_share_groups),
            g(&self.signature_algorithms),
            g(&self.supported_versions),
            protos(&self.alpn),
            protos(&self.alps),
            hex_list(&self.cert_compression),
            self.record_size_limit
                .map_or_else(|| "-".to_owned(), |v| format!("{v:04x}")),
            hex_list(&self.delegated_credentials),
            hex_bytes(&self.psk_modes),
            self.trust_anchors
                .as_deref()
                .map_or_else(|| "-".to_owned(), hex_bytes),
        )
    }
}

/// Reads TLS records from `io` until the first handshake message is complete and returns every
/// byte read, unchanged. Stops early (returning what it has) when the bytes are not a TLS
/// handshake, so the caller can replay them to a fallback acceptor. Never reads past a record.
pub(crate) async fn read_client_hello<R: AsyncRead + Unpin>(io: &mut R) -> io::Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(2048);
    let mut handshake_len = 0usize;
    let mut need: Option<usize> = None;
    loop {
        let mut header = [0u8; 5];
        io.read_exact(&mut header).await?;
        raw.extend_from_slice(&header);
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != 0x16 || raw.len() + len > MAX_HELLO_BYTES {
            return Ok(raw);
        }
        let start = raw.len();
        raw.resize(start + len, 0);
        io.read_exact(&mut raw[start..]).await?;
        if need.is_none() && handshake_len + len >= 4 {
            // The 4-byte handshake header may straddle records; reassemble it.
            let msg = handshake_message_prefix(&raw, 4);
            need = Some(4 + u24(&msg[1..4]));
        }
        handshake_len += len;
        if need.is_some_and(|n| handshake_len >= n) {
            return Ok(raw);
        }
    }
}

/// Concatenated handshake payload of the leading handshake records, truncated to the first
/// handshake message.
fn handshake_message(records: &[u8]) -> Option<Vec<u8>> {
    let mut msg = Vec::with_capacity(records.len());
    let mut r = Reader(records);
    while r.0.len() >= 5 {
        if r.u8()? != 0x16 {
            break;
        }
        r.take(2)?;
        msg.extend_from_slice(r.vec16()?);
    }
    if msg.len() < 4 {
        return None;
    }
    let total = 4 + u24(&msg[1..4]);
    (msg.len() >= total).then(|| {
        msg.truncate(total);
        msg
    })
}

/// First `n` bytes of the handshake payload carried by complete records in `records`.
fn handshake_message_prefix(records: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut off = 0;
    while off + 5 <= records.len() && out.len() < n {
        let len = usize::from(u16::from_be_bytes([records[off + 3], records[off + 4]]));
        let end = (off + 5 + len).min(records.len());
        out.extend_from_slice(&records[off + 5..end]);
        off = end;
    }
    out.truncate(n);
    out
}

fn u24(b: &[u8]) -> usize {
    (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
}

fn proto_list(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Reader(data);
    let mut out = Vec::new();
    while !r.0.is_empty() {
        let len = usize::from(r.u8()?);
        out.push(r.take(len)?.to_vec());
    }
    Some(out)
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        let _ = write!(s, "{byte:02x}");
    }
    s
}

fn hex_list(values: &[u16]) -> String {
    let mut s = String::with_capacity(values.len() * 5);
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{v:04x}");
    }
    s
}

fn sha256_12(input: &str) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, input.as_bytes());
    hex_bytes(&digest.as_ref()[..6])
}

/// Hex SHA-256 of `input`.
pub(crate) fn sha256_hex(input: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, input);
    hex_bytes(digest.as_ref())
}

/// Minimal big-endian TLS vector reader.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<usize> {
        self.take(3).map(u24)
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn u16_list(mut self) -> Option<Vec<u16>> {
        let mut out = Vec::with_capacity(self.0.len() / 2);
        while !self.0.is_empty() {
            out.push(self.u16()?);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_158: &[u8] = include_bytes!("../../tests/fixtures/hello/chrome158-macos.bin");
    const CHROME_158_B: &[u8] = include_bytes!("../../tests/fixtures/hello/chrome158-macos-b.bin");
    const FIREFOX_161: &[u8] = include_bytes!("../../tests/fixtures/hello/firefox161-macos.bin");
    const EDGE_158_WINDOWS: &[u8] =
        include_bytes!("../../tests/fixtures/hello/edge158-windows.bin");
    const CURL_8_7_1: &[u8] =
        include_bytes!("../../tests/fixtures/hello/curl8.7.1-macos-libressl.bin");

    // Expected JA4 strings computed by tlsprint v1.0.9 (`tlsprint fp -hex`) from the same bytes.
    #[test]
    fn ja4_matches_independent_implementation() {
        for (raw, want) in [
            (CHROME_158, "t13d1517h2_8daaf6152771_cb7bf5808d99"),
            (CHROME_158_B, "t13d1517h2_8daaf6152771_cb7bf5808d99"),
            (FIREFOX_161, "t13d1517h2_8daaf6152771_3cbfd9057e0d"),
            (EDGE_158_WINDOWS, "t13d1516h2_8daaf6152771_806a8c22fdea"),
            (CURL_8_7_1, "t13d4907h2_0d8feac7bc37_7395dae3b2f3"),
        ] {
            let spec = HelloSpec::parse_records(raw).expect("parse");
            assert_eq!(spec.ja4(), want);
        }
    }

    #[test]
    fn identity_ignores_grease_order_and_padding() {
        let a = HelloSpec {
            cipher_suites: vec![0x0a0a, 0x1301],
            extensions: vec![0x1a1a, 0x0000, 0x0010, EXT_PADDING],
            signature_algorithms: vec![0x2a2a, 0x0403],
            ..HelloSpec::default()
        };
        let b = HelloSpec {
            cipher_suites: vec![0x3a3a, 0x1301],
            extensions: vec![0x0010, 0x4a4a, 0x0000],
            signature_algorithms: vec![0x5a5a, 0x0403],
            ..HelloSpec::default()
        };
        assert_eq!(a.identity(), b.identity());
        let c = HelloSpec {
            supported_groups: vec![0x001d],
            ..a.clone()
        };
        assert_ne!(a.identity(), c.identity());
        let d = HelloSpec {
            psk_modes: vec![1],
            ..a.clone()
        };
        assert_ne!(a.identity(), d.identity());
    }

    #[test]
    fn chrome_158_fields() {
        let spec = HelloSpec::parse_records(CHROME_158).expect("parse");
        assert_eq!(spec.server_name.as_deref(), Some("fp.example.com"));
        assert!(spec.uses_grease());
        assert_eq!(spec.max_version(), 0x0304);
        assert_eq!(spec.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(spec.alps, vec![b"h2".to_vec()]);
        assert!(spec.has_extension(EXT_ALPS));
        assert_eq!(spec.cert_compression, vec![2]);
        let groups: Vec<u16> = spec
            .supported_groups
            .iter()
            .copied()
            .filter(|&g| !is_grease(g))
            .collect();
        assert_eq!(groups, vec![0x11ec, 0x001d, 0x0017, 0x0018]);
        let shares: Vec<u16> = spec
            .key_share_groups
            .iter()
            .copied()
            .filter(|&g| !is_grease(g))
            .collect();
        assert_eq!(shares, vec![0x11ec, 0x001d]);
        assert!(spec.signature_algorithms.iter().any(|&s| is_grease(s)));
        assert!(spec.signature_algorithms.contains(&0x0904));
        assert!(spec.trust_anchors.as_ref().is_some_and(|t| !t.is_empty()));
        assert!(spec.has_extension(EXT_ECH));
    }

    #[test]
    fn reader_stops_after_hello_and_handles_split_records() {
        // Split the Chrome hello's handshake payload over two records.
        let msg = handshake_message(CHROME_158).expect("msg");
        let mut records = Vec::new();
        for chunk in [&msg[..2], &msg[2..]] {
            records.extend_from_slice(&[0x16, 0x03, 0x01]);
            records.extend_from_slice(
                &u16::try_from(chunk.len())
                    .expect("hello fits one record")
                    .to_be_bytes(),
            );
            records.extend_from_slice(chunk);
        }
        let mut input = records.clone();
        input.extend_from_slice(b"trailing application bytes");
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let got = rt
            .block_on(read_client_hello(&mut input.as_slice()))
            .expect("read");
        assert_eq!(got, records);
        assert_eq!(HelloSpec::parse_records(&got).expect("parse").ja4(), {
            HelloSpec::parse_records(CHROME_158).expect("parse").ja4()
        });
    }

    #[test]
    fn non_handshake_bytes_are_returned_unparsed() {
        let input = b"\x17\x03\x03\x00\x05hello";
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let got = rt
            .block_on(read_client_hello(&mut input.as_slice()))
            .expect("read");
        assert_eq!(got, &input[..5]);
        assert!(HelloSpec::parse_records(&got).is_none());
    }

    #[test]
    fn truncated_hello_is_rejected() {
        assert!(HelloSpec::parse_records(&CHROME_158[..CHROME_158.len() - 10]).is_none());
    }
}

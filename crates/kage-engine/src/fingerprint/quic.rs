//! QUIC upstream connections that present the client's own fingerprint: a BoringSSL TLS 1.3
//! session (the client's ClientHello, its QUIC transport parameters in its order) plugged into
//! quinn as its crypto, quinn configured with the client's limits, connection id lengths and
//! first-datagram size, and the client's HTTP/3 connection start.
//
// The session follows quinn-boring's `session.rs` (MIT/Apache-2.0,
// https://github.com/quinn-rs/quinn-boring).

use std::any::Any;
use std::sync::{Arc, LazyLock};

use btls::ex_data::Index;
use btls::ssl::{
    QuicEncryptionLevel, QuicMethod, QuicMethodError, Ssl, SslAlert, SslCipherRef, SslRef,
};
use kage_quic::h3::{ClientH3Capture, ClientSpec};
use kage_quic::quic::ClientInitial;
use kage_quic::quic::keys::{self, Aead, QuicVersion};
use kage_quic::quic::tp::{self, TpEntry};
use quinn::crypto::{self, ExportKeyingMaterialError, KeyPair, Keys};
use quinn::{ConnectError, ConnectionId, Side, TransportErrorCode};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;

use super::hello::{EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY, HelloSpec};
use super::quicspec::QuicSpec;
use super::tls::{CtxProfile, configure_ssl, connector_for};
use crate::connection::{ConnContext, QuicCapture};
use crate::upstream::UpstreamTlsPolicy;

const LEVELS: [QuicEncryptionLevel; 4] = [
    QuicEncryptionLevel::INITIAL,
    QuicEncryptionLevel::EARLY_DATA,
    QuicEncryptionLevel::HANDSHAKE,
    QuicEncryptionLevel::APPLICATION,
];

fn level_index(level: QuicEncryptionLevel) -> usize {
    LEVELS.iter().position(|&l| l == level).unwrap_or(0)
}

/// What BoringSSL handed one connection through the QUIC method.
#[derive(Default)]
struct QuicState {
    read: [Option<(Aead, Vec<u8>)>; 4],
    write: [Option<(Aead, Vec<u8>)>; 4],
    /// Handshake data not given to quinn yet, by level.
    pending: [Vec<u8>; 4],
    alert: Option<u8>,
}

static STATE: LazyLock<Index<Ssl, QuicState>> =
    LazyLock::new(|| Ssl::new_ex_index().expect("BoringSSL allocates an ex-data index"));

fn state(ssl: &mut SslRef) -> Result<&mut QuicState, QuicMethodError> {
    ssl.ex_data_mut(*STATE).ok_or(QuicMethodError)
}

fn aead_of(cipher: &SslCipherRef) -> Result<Aead, QuicMethodError> {
    Aead::from_suite(cipher.protocol_id()).ok_or(QuicMethodError)
}

/// The QUIC method of mirrored contexts: records secrets and handshake data per connection.
pub(crate) struct QuicCallbacks;

impl QuicMethod for QuicCallbacks {
    fn set_read_secret(
        &self,
        ssl: &mut SslRef,
        level: QuicEncryptionLevel,
        cipher: &SslCipherRef,
        secret: &[u8],
    ) -> Result<(), QuicMethodError> {
        let aead = aead_of(cipher)?;
        state(ssl)?.read[level_index(level)] = Some((aead, secret.to_vec()));
        Ok(())
    }

    fn set_write_secret(
        &self,
        ssl: &mut SslRef,
        level: QuicEncryptionLevel,
        cipher: &SslCipherRef,
        secret: &[u8],
    ) -> Result<(), QuicMethodError> {
        let aead = aead_of(cipher)?;
        state(ssl)?.write[level_index(level)] = Some((aead, secret.to_vec()));
        Ok(())
    }

    fn add_handshake_data(
        &self,
        ssl: &mut SslRef,
        level: QuicEncryptionLevel,
        data: &[u8],
    ) -> Result<(), QuicMethodError> {
        state(ssl)?.pending[level_index(level)].extend_from_slice(data);
        Ok(())
    }

    fn flush_flight(&self, _ssl: &mut SslRef) -> Result<(), QuicMethodError> {
        Ok(())
    }

    fn send_alert(
        &self,
        ssl: &mut SslRef,
        _level: QuicEncryptionLevel,
        alert: SslAlert,
    ) -> Result<(), QuicMethodError> {
        state(ssl)?.alert = u8::try_from(alert.as_raw()).ok();
        Ok(())
    }
}

/// quinn client crypto that mirrors a captured QUIC hello.
pub(crate) struct BtlsQuicClientConfig {
    pub(crate) spec: HelloSpec,
    pub(crate) quic: QuicSpec,
    pub(crate) alpn: Vec<Vec<u8>>,
    pub(crate) policy: Arc<UpstreamTlsPolicy>,
}

impl crypto::ClientConfig for BtlsQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let qv = QuicVersion::from_u32(version).ok_or(ConnectError::UnsupportedVersion)?;
        let fail = |e: &dyn std::fmt::Display| ConnectError::InvalidServerName(e.to_string());
        let entry = connector_for(CtxProfile::from_quic_spec(&self.spec, &self.policy))
            .map_err(|e| fail(&e))?;
        let mut ssl = configure_ssl(
            &entry,
            &self.spec,
            server_name,
            &self.alpn,
            self.policy.verifies(),
        )
        .map_err(|e| fail(&e))?;
        ssl.set_connect_state();
        if self
            .spec
            .has_extension(EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY)
        {
            ssl.set_quic_use_legacy_codepoint(true);
        }
        let tp = encode_client_tp(&self.quic, params, version);
        ssl.set_quic_transport_params(&tp).map_err(|e| fail(&e))?;
        ssl.set_ex_data(*STATE, QuicState::default());
        let mut session = BtlsSession {
            ssl,
            version: qv,
            write_level: 0,
            got_handshake_data: false,
            next: None,
        };
        // Produces the ClientHello (BoringSSL then waits for the server).
        if let Err(e) = session.ssl.do_handshake()
            && !matches!(
                e,
                btls::ssl::ErrorCode::WANT_READ | btls::ssl::ErrorCode::WANT_WRITE
            )
        {
            return Err(ConnectError::InvalidServerName(format!(
                "TLS handshake: {e:?}"
            )));
        }
        Ok(Box::new(session))
    }
}

struct BtlsSession {
    ssl: Ssl,
    version: QuicVersion,
    /// Index into [`LEVELS`] of the level quinn currently writes at.
    write_level: usize,
    got_handshake_data: bool,
    /// Current 1-RTT secrets `(aead, local, remote)`, rolled by key updates.
    next: Option<(Aead, Vec<u8>, Vec<u8>)>,
}

impl BtlsSession {
    fn state(&mut self) -> &mut QuicState {
        self.ssl
            .ex_data_mut(*STATE)
            .expect("set in start_session before the session exists")
    }

    fn tls_error(&mut self, reason: String) -> TransportError {
        let code = match self.state().alert {
            Some(alert) => TransportErrorCode::crypto(alert),
            None => TransportErrorCode::PROTOCOL_VIOLATION,
        };
        TransportError {
            code,
            frame: None,
            reason,
        }
    }
}

impl crypto::Session for BtlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys::initial_keys(self.version, dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(quinn::crypto::rustls::HandshakeData {
            protocol: self.ssl.selected_alpn_protocol().map(<[u8]>::to_vec),
            server_name: None,
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let chain = self.ssl.peer_cert_chain()?;
        let ders: Vec<Vec<u8>> = chain.iter().filter_map(|c| c.to_der().ok()).collect();
        Some(Box::new(ders))
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        !self.ssl.is_init_finished()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let level = self.ssl.quic_read_level();
        if let Err(e) = self.ssl.provide_quic_data(level, buf) {
            return Err(self.tls_error(format!("TLS data: {e}")));
        }
        let res = if self.ssl.is_init_finished() {
            self.ssl.process_quic_post_handshake()
        } else {
            self.ssl.do_handshake()
        };
        match res {
            Ok(()) => {}
            Err(e) if e == btls::ssl::ErrorCode::WANT_READ => {}
            Err(e) => return Err(self.tls_error(format!("TLS handshake: {e:?}"))),
        }
        if !self.got_handshake_data
            && (self.ssl.selected_alpn_protocol().is_some() || self.ssl.is_init_finished())
        {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self.ssl.peer_quic_transport_params() {
            None => Ok(None),
            Some(raw) => TransportParameters::read(Side::Client, &mut &raw[..])
                .map(Some)
                .map_err(Into::into),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let level = self.write_level;
        let version = self.version;
        let st = self.state();
        buf.append(&mut st.pending[level]);
        let next = match level {
            0 => 2,
            2 => 3,
            _ => return None,
        };
        let (aead, local) = st.write[next].clone()?;
        let (_, remote) = st.read[next].clone()?;
        let keys = keys::keys_from_secrets(version, aead, &local, &remote);
        if next == 3 {
            self.next = Some((aead, local, remote));
        }
        self.write_level = next;
        Some(keys)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let version = self.version;
        let (aead, local, remote) = self.next.as_mut()?;
        *local = keys::next_secret(version, *aead, local);
        *remote = keys::next_secret(version, *aead, remote);
        Some(keys::packet_keys_from_secrets(
            version, *aead, local, remote,
        ))
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_at) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut packet = Vec::with_capacity(header.len() + tag_at);
        packet.extend_from_slice(header);
        packet.extend_from_slice(&payload[..tag_at]);
        keys::retry_tag(self.version, orig_dst_cid, &packet)[..] == payload[tag_at..]
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let label = std::str::from_utf8(label).map_err(|_| ExportKeyingMaterialError)?;
        self.ssl
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)
    }
}

/// Safe upper bound for mirrored `initial_max_streams_{bidi,uni}` so an untrusted QUIC Initial
/// cannot trigger synchronous O(N) stream allocation inside `quinn_proto::StreamsState::new`.
const MAX_MIRROR_STREAMS: u64 = 1024;
/// Safe upper bound for mirrored `max_datagram_frame_size`.
const MAX_MIRROR_DATAGRAM_BUF: usize = 1 << 20;
/// Longest local idle timeout (ms) of a mirrored upstream QUIC connection; the advertised
/// transport parameter is still written unchanged. quiche's kMaximumIdleTimeoutSecs.
const MAX_MIRROR_IDLE_MS: u64 = 600_000;

/// The local idle timeout for an advertised `max_idle_timeout` (0 or absent: quinn's default).
fn mirror_idle_ms(advertised: Option<u64>) -> Option<u64> {
    advertised
        .filter(|ms| *ms != 0)
        .map(|ms| ms.min(MAX_MIRROR_IDLE_MS))
}

/// The client transport parameters sent upstream: the captured list in its order, with quinn's
/// real source connection id, fresh GREASE, the CID limit clamped to quinn's and the chosen
/// version in `version_information`. Parameters only quinn would send are dropped.
pub(crate) fn encode_client_tp(
    quic: &QuicSpec,
    quinn_params: &TransportParameters,
    version: u32,
) -> Vec<u8> {
    let mut own = Vec::new();
    quinn_params.write(&mut own);
    let own = tp::parse_tp(&own).unwrap_or_default();
    let own_value = |id: u64| own.iter().find(|e| e.id == id).map(|e| e.value.clone());
    let own_cid_limit = own
        .iter()
        .find(|e| e.id == tp::ACTIVE_CID_LIMIT)
        .and_then(TpEntry::int)
        .unwrap_or(2);
    let max_stream_window = [
        tp::MAX_STREAM_DATA_BIDI_LOCAL,
        tp::MAX_STREAM_DATA_BIDI_REMOTE,
        tp::MAX_STREAM_DATA_UNI,
    ]
    .iter()
    .filter_map(|id| quic.int(*id))
    .max();
    // quinn uses one stream_receive_window for all three stream types and only sends
    // MAX_STREAM_DATA once 1/8 of it has been read. Raising any smaller advertised stream window
    // to at least max/4 keeps wire limits strictly above quinn's update threshold (preventing
    // flow-control deadlock on heterogeneous profiles such as Firefox).
    let min_stream_window = max_stream_window.map(|m| m / 4).unwrap_or(0);
    let mut out = Vec::with_capacity(quic.transport_params.len() + 1);
    let mut has_scid = false;
    for e in &quic.transport_params {
        let entry = match e.id {
            tp::INITIAL_SCID => {
                has_scid = true;
                TpEntry {
                    id: e.id,
                    value: own_value(tp::INITIAL_SCID).unwrap_or_default(),
                }
            }
            id if tp::is_grease_tp(id) => {
                let mut value = vec![0u8; e.value.len()];
                aws_lc_rs::rand::fill(&mut value).expect("OS random source");
                TpEntry {
                    id: tp::random_grease_tp_id(),
                    value,
                }
            }
            tp::MAX_STREAM_DATA_BIDI_LOCAL
            | tp::MAX_STREAM_DATA_BIDI_REMOTE
            | tp::MAX_STREAM_DATA_UNI => {
                let limit = e
                    .int()
                    .unwrap_or(0)
                    .max(min_stream_window)
                    .min(kage_quic::varint::MAX);
                let mut value = Vec::new();
                kage_quic::varint::put(&mut value, limit);
                TpEntry { id: e.id, value }
            }
            tp::MAX_STREAMS_BIDI | tp::MAX_STREAMS_UNI => {
                let limit = e.int().unwrap_or(0).min(MAX_MIRROR_STREAMS);
                let mut value = Vec::new();
                kage_quic::varint::put(&mut value, limit);
                TpEntry { id: e.id, value }
            }
            tp::ACTIVE_CID_LIMIT => {
                let limit = e.int().unwrap_or(2).min(own_cid_limit);
                let mut value = Vec::new();
                kage_quic::varint::put(&mut value, limit);
                TpEntry { id: e.id, value }
            }
            tp::VERSION_INFORMATION if e.value.len() >= 4 => {
                // Chosen version, then the available versions with GREASE ones fresh.
                // RFC 9368 §6.3 requires `chosen_version` to appear in `available_versions`.
                let mut value = version.to_be_bytes().to_vec();
                let mut has_chosen = false;
                for v in e.value[4..].chunks(4) {
                    match <[u8; 4]>::try_from(v) {
                        Ok(v) if tp::is_grease_version(u32::from_be_bytes(v)) => {
                            value.extend_from_slice(&tp::random_grease_version().to_be_bytes());
                        }
                        Ok(v) => {
                            if u32::from_be_bytes(v) == version {
                                has_chosen = true;
                            }
                            value.extend_from_slice(&v);
                        }
                        Err(_) => value.extend_from_slice(v),
                    }
                }
                if !has_chosen {
                    value.extend_from_slice(&version.to_be_bytes());
                }
                TpEntry { id: e.id, value }
            }
            _ => e.clone(),
        };
        out.push(entry);
    }
    if !has_scid {
        out.push(TpEntry {
            id: tp::INITIAL_SCID,
            value: own_value(tp::INITIAL_SCID).unwrap_or_default(),
        });
    }
    tp::encode_tp(&out)
}

/// quinn configuration mirroring a captured QUIC spec: `(transport, endpoint, dcid_len)`.
/// Receive windows equal the advertised ones, so quinn never rejects what the peer may send.
pub(crate) fn quinn_configs(
    quic: &QuicSpec,
) -> (quinn::TransportConfig, quinn::EndpointConfig, Option<u8>) {
    let mut t = quinn::TransportConfig::default();
    let mut ep = quinn::EndpointConfig::default();
    let varint = |v: u64| quinn::VarInt::from_u64(v.min(kage_quic::varint::MAX)).ok();
    // A client advertising no idle timeout (0) still gets quinn's local default, so a dead
    // upstream ends; the advertised transport parameter is written unchanged.
    if let Some(ms) = mirror_idle_ms(quic.int(tp::MAX_IDLE)) {
        t.max_idle_timeout(varint(ms).map(quinn::IdleTimeout::from));
    }
    if let Some(v) = quic.int(tp::MAX_UDP_PAYLOAD).filter(|v| *v >= 1200) {
        let _ = ep.max_udp_payload_size(u16::try_from(v.min(65_527)).unwrap_or(65_527));
    }
    match quic.int(tp::INITIAL_MAX_DATA).and_then(varint) {
        Some(v) => {
            t.receive_window(v);
        }
        None => {
            t.receive_window(quinn::VarInt::from_u32(0));
        }
    }
    let stream_window = [
        tp::MAX_STREAM_DATA_BIDI_LOCAL,
        tp::MAX_STREAM_DATA_BIDI_REMOTE,
        tp::MAX_STREAM_DATA_UNI,
    ]
    .iter()
    .filter_map(|id| quic.int(*id))
    .max();
    if let Some(v) = stream_window.and_then(varint) {
        t.stream_receive_window(v);
    }
    if let Some(v) = quic
        .int(tp::MAX_STREAMS_BIDI)
        .map(|v| v.min(MAX_MIRROR_STREAMS))
        .and_then(varint)
    {
        t.max_concurrent_bidi_streams(v);
    }
    if let Some(v) = quic
        .int(tp::MAX_STREAMS_UNI)
        .map(|v| v.min(MAX_MIRROR_STREAMS))
        .and_then(varint)
    {
        t.max_concurrent_uni_streams(v);
    }
    t.datagram_receive_buffer_size(quic.int(tp::MAX_DATAGRAM_FRAME).map(|v| {
        usize::try_from(v)
            .unwrap_or(MAX_MIRROR_DATAGRAM_BUF)
            .min(MAX_MIRROR_DATAGRAM_BUF)
    }));
    if quic.has(tp::GREASE_QUIC_BIT) {
        ep.grease_quic_bit(true);
    }
    let size = quic.initial_datagram_size.clamp(1200, 1500);
    t.initial_mtu(size);
    t.min_mtu(size);
    let scid_len = usize::from(quic.scid_len.min(20));
    ep.cid_generator(move || Box::new(quinn_proto::RandomConnectionIdGenerator::new(scid_len)));
    (t, ep, Some(quic.dcid_len.min(20)))
}

/// Records the client's QUIC hello on the connection (and the dump files).
pub(crate) fn capture_client(conn_ctx: &ConnContext, initial: &ClientInitial, authority: &str) {
    if !super::enabled() {
        return;
    }
    let Some(hello) = HelloSpec::parse(&initial.client_hello) else {
        return;
    };
    hello.report_unknown();
    let Some(spec) = QuicSpec::from_initial(initial, &hello) else {
        return;
    };
    if let Some(d) = super::Dump::new(hello.server_name.as_deref().unwrap_or(authority)) {
        d.write("quic-hello", &initial.client_hello);
        d.write_ext(
            "quic.json",
            serde_json::to_string(&spec).unwrap_or_default().as_bytes(),
        );
        let _ = conn_ctx.quic_dump.set(d);
    }
    let _ = conn_ctx.client_quic.set(QuicCapture {
        raw_hello: initial.client_hello.clone(),
        ja4: hello.ja4_quic(),
        identity: hello.identity(),
        hello,
        spec,
    });
}

/// Records the client's HTTP/3 connection start on the connection (and the dump file).
pub(crate) fn capture_client_h3(conn_ctx: &ConnContext, capture: &ClientH3Capture) {
    if !super::enabled() {
        return;
    }
    if let Some(d) = conn_ctx.quic_dump.get() {
        d.write("h3", &capture.control);
    }
    if let Some(spec) = ClientSpec::from_capture(capture) {
        let _ = conn_ctx
            .client_h3
            .set(serde_json::to_string(&spec).unwrap_or_default());
    }
}

/// The HTTP/3 connection start to send upstream for this client.
pub(crate) fn upstream_h3_spec(
    conn_ctx: &ConnContext,
    capture: Option<&ClientH3Capture>,
) -> ClientSpec {
    if let Some(spec) = capture.and_then(ClientSpec::from_capture) {
        return spec;
    }
    if let Some(q) = conn_ctx.client_quic.get() {
        return super::profiles::h3_for_quic(&q.hello);
    }
    // A TCP client going upstream over HTTP/3: its browser profile's HTTP/3 start.
    match conn_ctx
        .client_hello()
        .and_then(super::profiles::quic_for_tcp)
    {
        Some((hello, _)) => super::profiles::h3_for_quic(&hello),
        None => ClientSpec::raw(),
    }
}

/// quinn settings and crypto that mirror a QUIC fingerprint.
pub(crate) struct QuicMirror {
    pub(crate) crypto: Arc<dyn quinn::crypto::ClientConfig>,
    pub(crate) transport: Arc<quinn::TransportConfig>,
    pub(crate) endpoint: quinn::EndpointConfig,
    pub(crate) dcid_len: Option<u8>,
}

impl QuicMirror {
    pub(crate) fn new(hello: HelloSpec, quic: QuicSpec, policy: Arc<UpstreamTlsPolicy>) -> Self {
        let (transport, endpoint, dcid_len) = quinn_configs(&quic);
        let alpn = if hello.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            hello.alpn.clone()
        };
        Self {
            crypto: Arc::new(BtlsQuicClientConfig {
                spec: hello,
                quic,
                alpn,
                policy,
            }),
            transport: Arc::new(transport),
            endpoint,
            dcid_len,
        }
    }
}

/// The QUIC mirror of this connection's client: its own QUIC capture, else the profile that
/// matches its TCP hello.
pub(crate) fn mirror_for(
    conn_ctx: &ConnContext,
    policy: Arc<UpstreamTlsPolicy>,
) -> Option<QuicMirror> {
    if !super::enabled() {
        return None;
    }
    if let Some(q) = conn_ctx.client_quic.get() {
        return Some(QuicMirror::new(q.hello.clone(), q.spec.clone(), policy));
    }
    let tcp = conn_ctx.client_hello()?;
    let (hello, quic) = super::profiles::quic_for_tcp(tcp)?;
    Some(QuicMirror::new(hello, quic, policy))
}

/// The TCP hello the TCP fallback of an HTTP/3 upstream presents: the client's own, or for a
/// QUIC-only client that of its matching profile.
pub(crate) fn tcp_mirror_spec(conn_ctx: &ConnContext) -> Option<HelloSpec> {
    if !super::enabled() {
        return None;
    }
    if let Some(hello) = conn_ctx.client_hello() {
        return Some(hello.clone());
    }
    let q = conn_ctx.client_quic.get()?;
    super::profiles::tcp_for_quic(&q.hello).map(|(hello, _)| hello)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirrored_idle_timeout_is_clamped() {
        assert_eq!(mirror_idle_ms(Some(0)), None);
        assert_eq!(mirror_idle_ms(None), None);
        assert_eq!(mirror_idle_ms(Some(30_000)), Some(30_000));
        assert_eq!(mirror_idle_ms(Some(1 << 61)), Some(600_000));
    }

    fn chrome_like() -> QuicSpec {
        let int = |v: u64| {
            let mut b = Vec::new();
            kage_quic::varint::put(&mut b, v);
            b
        };
        QuicSpec {
            version: 1,
            dcid_len: 8,
            scid_len: 0,
            initial_datagram_size: 1250,
            transport_params: vec![
                TpEntry {
                    id: tp::MAX_DATAGRAM_FRAME,
                    value: int(65_536),
                },
                TpEntry {
                    id: 0x4752,
                    value: b"\x00\x00\x00\x01".to_vec(),
                },
                TpEntry {
                    id: tp::INITIAL_SCID,
                    value: Vec::new(),
                },
                TpEntry {
                    id: tp::MAX_IDLE,
                    value: int(30_000),
                },
                TpEntry {
                    id: 27,
                    value: vec![1, 2, 3],
                },
                TpEntry {
                    id: tp::ACTIVE_CID_LIMIT,
                    value: int(8),
                },
                TpEntry {
                    id: tp::INITIAL_MAX_DATA,
                    value: int(15_728_640),
                },
                TpEntry {
                    id: tp::VERSION_INFORMATION,
                    value: vec![0, 0, 0, 1, 0, 0, 0, 1],
                },
                TpEntry {
                    id: tp::MAX_STREAM_DATA_BIDI_LOCAL,
                    value: int(6_291_456),
                },
                TpEntry {
                    id: tp::MAX_STREAMS_BIDI,
                    value: int(100),
                },
                TpEntry {
                    id: tp::GREASE_QUIC_BIT,
                    value: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn quic_tp_rewrite_keeps_profile_order() {
        let spec = chrome_like();
        let (transport, endpoint, dcid) = quinn_configs(&spec);
        let _ = (transport, endpoint);
        assert_eq!(dcid, Some(8));
        // quinn's own parameters for a client with a 4-byte source connection id.
        let own = [
            TpEntry {
                id: tp::INITIAL_SCID,
                value: vec![9, 9, 9, 9],
            },
            TpEntry {
                id: tp::ACTIVE_CID_LIMIT,
                value: vec![5],
            },
            TpEntry {
                id: tp::MIN_ACK_DELAY,
                value: vec![0x40, 0x64],
            },
        ];
        let quinn_params = TransportParameters::read(Side::Server, &mut &tp::encode_tp(&own)[..])
            .expect("quinn parses its own parameters");
        let out = tp::parse_tp(&encode_client_tp(&spec, &quinn_params, 1)).expect("parses");
        let ids: Vec<u64> = out.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), spec.transport_params.len());
        for (got, want) in out.iter().zip(&spec.transport_params) {
            if tp::is_grease_tp(want.id) {
                assert!(tp::is_grease_tp(got.id));
                assert_eq!(got.value.len(), want.value.len());
            } else {
                assert_eq!(got.id, want.id);
            }
        }
        let get = |id| out.iter().find(|e| e.id == id).expect("present");
        assert_eq!(get(tp::INITIAL_SCID).value, [9, 9, 9, 9]);
        assert_eq!(get(tp::ACTIVE_CID_LIMIT).int(), Some(5));
        assert_eq!(get(0x4752).value, b"\x00\x00\x00\x01");
        assert!(!out.iter().any(|e| e.id == tp::MIN_ACK_DELAY));
    }

    /// The first flight of a QUIC client dialing through `crypto`, decrypted.
    async fn first_flight(
        crypto: Arc<dyn quinn::crypto::ClientConfig>,
        transport: Option<(
            Arc<quinn::TransportConfig>,
            quinn::EndpointConfig,
            Option<u8>,
        )>,
    ) -> (ClientInitial, usize) {
        use kage_quic::quic::{InitialParser, InitialStatus};
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
        let local: std::net::SocketAddr = "127.0.0.1:40001".parse().expect("addr");
        let (sock, _inbound) = kage_quic::quic::virtual_socket(
            local,
            Arc::new(move |_, b| {
                let _ = tx.send(b);
            }),
        );
        let (t, ep_cfg, dcid) = transport.unwrap_or_else(|| {
            (
                Arc::new(quinn::TransportConfig::default()),
                quinn::EndpointConfig::default(),
                None,
            )
        });
        let ep = quinn::Endpoint::new_with_abstract_socket(
            ep_cfg,
            None,
            sock,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("endpoint");
        let mut cfg = quinn::ClientConfig::new(crypto);
        cfg.transport_config(t);
        if let Some(len) = dcid {
            cfg.initial_dst_cid_provider(Arc::new(move || {
                ConnectionId::new(&vec![7u8; usize::from(len.max(8))])
            }));
        }
        let _connecting = ep
            .connect_with(cfg, "127.0.0.1:443".parse().expect("addr"), "example.com")
            .expect("connect");
        let mut p = InitialParser::new();
        let mut first_len = 0;
        loop {
            let d = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .expect("first flight")
                .expect("open");
            if first_len == 0 {
                first_len = d.len();
            }
            match p.feed(&d) {
                InitialStatus::NeedMore => {}
                InitialStatus::Complete(ci) => return (ci, first_len),
                InitialStatus::NotQuic => panic!("not a QUIC Initial"),
            }
        }
    }

    #[tokio::test]
    async fn quic_mirror_reproduces_hello_and_completes_h3() {
        // The captured client: quinn + rustls (no GREASE, so the extension order, 0x39
        // included, goes through SSL_CTX_set_extension_permutation).
        let rustls = kage_quic::quic::rustls_client_crypto(true, vec![b"h3".to_vec()]);
        let (ci, _) = first_flight(rustls, None).await;
        let hello = HelloSpec::parse(&ci.client_hello).expect("hello parses");
        let mut quic = QuicSpec::from_initial(&ci, &hello).expect("quic spec");
        quic.initial_datagram_size = 1250;
        connector_for(CtxProfile::from_quic_spec(
            &hello,
            &UpstreamTlsPolicy::insecure(),
        ))
        .expect("BoringSSL accepts the QUIC extension order (0x39 included)");

        // What the mirror sends.
        let m = QuicMirror::new(
            hello.clone(),
            quic.clone(),
            Arc::new(UpstreamTlsPolicy::insecure()),
        );
        let (mine, first_len) = first_flight(
            Arc::clone(&m.crypto),
            Some((Arc::clone(&m.transport), m.endpoint.clone(), m.dcid_len)),
        )
        .await;
        let got = HelloSpec::parse(&mine.client_hello).expect("mirrored hello parses");
        assert!(got.ja4_quic().starts_with('q'));
        assert_eq!(got.cipher_suites, hello.cipher_suites);
        assert_eq!(got.alpn, hello.alpn);
        // A TLS 1.3-only BoringSSL hello carries no TLS 1.2 extensions (extended master
        // secret, EC point formats) that rustls still sends; the rest keeps its order.
        let tls13_only = |exts: &[u16]| -> Vec<u16> {
            exts.iter()
                .copied()
                .filter(|e| ![0x0017, 0x000b].contains(e))
                .collect()
        };
        assert_eq!(
            got.extensions,
            tls13_only(&hello.extensions),
            "extension order is mirrored"
        );
        assert_eq!(mine.dcid.len(), usize::from(quic.dcid_len.max(8)));
        assert_eq!(mine.scid.len(), usize::from(quic.scid_len));
        assert_eq!(first_len, 1250);
        let sent = QuicSpec::from_initial(&mine, &got).expect("tp");
        let ids = |s: &QuicSpec| -> Vec<u64> {
            s.transport_params
                .iter()
                .map(|e| if tp::is_grease_tp(e.id) { 27 } else { e.id })
                .collect()
        };
        assert_eq!(ids(&sent), ids(&quic));

        // And it completes a real handshake plus an HTTP/3 exchange.
        let origin = kage_quic::testing::spawn_origin(|req| {
            http::Response::builder()
                .status(200)
                .body(bytes::Bytes::from(format!("btls {}", req.uri.path())))
                .expect("response")
        });
        let mut opts = kage_quic::quic::DialOptions::new(
            vec![origin],
            "localhost",
            m.crypto,
            std::time::Duration::from_secs(5),
        );
        opts.transport = m.transport;
        opts.endpoint = m.endpoint;
        opts.dcid_len = m.dcid_len;
        let conn = kage_quic::quic::dial(opts)
            .await
            .expect("btls QUIC handshake");
        let (status, body) =
            kage_quic::testing::h3_get(conn, &format!("https://localhost:{}/x", origin.port()))
                .await;
        assert_eq!(status, 200);
        assert_eq!(body, "btls /x");
    }
}

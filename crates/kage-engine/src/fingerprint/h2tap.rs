//! Client HTTP/2 preface tap: reads the client's connection preface, SETTINGS, WINDOW_UPDATE,
//! PRIORITY frames and first HEADERS (before the hyper server sees them), and turns them into an
//! `http2` client builder that sends the same SETTINGS order/values, connection window, PRIORITY
//! frames, HEADERS priority and pseudo-header order upstream.
//
// The Chrome fallback values follow wreq-util `src/emulate/profile/chrome/http2.rs`
// (Apache-2.0, https://github.com/0x676e67/wreq-util).

use std::time::Duration;

use http2::client::Builder;
use http2::frame::{
    Priorities, Priority, PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency,
    StreamId,
};
use kage_http::h2::fragment;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Instant;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Wait for the preface and first SETTINGS.
const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
/// After SETTINGS, wait at most this long for the first HEADERS (a client may wait for the
/// server's SETTINGS first).
const HEADERS_WAIT: Duration = Duration::from_millis(50);
const MAX_TAP_BYTES: usize = 64 * 1024;

const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FLAG_ACK: u8 = 0x1;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

/// Highest PRIORITY stream id mirrored: the first request then opens at most `StreamId::MAX`.
const MAX_PRIORITY_STREAM: u32 = (1 << 31) - 3;

/// First client stream after PRIORITY frames up to `max_id` (odd, `>= max_id + 2`): a stream a
/// PRIORITY frame named is idle-but-used, and opening one below it is a protocol error.
fn first_stream_after(max_id: u32) -> u32 {
    (max_id + 2) | 1
}

/// Default connection-level window before any WINDOW_UPDATE (RFC 9113 §6.9.2).
const DEFAULT_CONN_WINDOW: u32 = 65_535;
/// Largest flow-control window (RFC 9113 §6.9.1).
const MAX_WINDOW: u32 = (1 << 31) - 1;
/// Valid SETTINGS_MAX_FRAME_SIZE range (RFC 9113 §6.5.2).
const MAX_FRAME_SIZE_RANGE: std::ops::RangeInclusive<u32> = 16_384..=16_777_215;

/// Stream priority as sent on the wire (`weight` is the raw byte, i.e. weight - 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct WirePriority {
    pub dependency: u32,
    pub weight: u8,
    pub exclusive: bool,
}

/// The fingerprint-relevant part of a client's HTTP/2 connection start.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct H2Spec {
    /// SETTINGS parameters in wire order.
    pub settings: Vec<(u16, u32)>,
    /// Stream-0 WINDOW_UPDATE increment.
    pub window_update: Option<u32>,
    /// PRIORITY frames sent before the first request: `(stream id, priority)`.
    pub priorities: Vec<(u32, WirePriority)>,
    /// Priority carried by the first HEADERS frame.
    pub headers_priority: Option<WirePriority>,
    /// Pseudo-header names of the first request, in order (`:method`, ...).
    pub pseudo_order: Vec<String>,
}

impl H2Spec {
    /// Chrome 131+ (unchanged through 158): akamai `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`.
    pub(crate) fn chrome() -> Self {
        Self {
            settings: vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)],
            window_update: Some(15_663_105),
            priorities: Vec::new(),
            headers_priority: Some(WirePriority {
                dependency: 0,
                weight: 255,
                exclusive: true,
            }),
            pseudo_order: [":method", ":authority", ":scheme", ":path"]
                .map(str::to_owned)
                .to_vec(),
        }
    }

    /// Builds an `http2` client that starts connections like the tapped client.
    pub(crate) fn client_builder(&self) -> Builder {
        let mut b = Builder::new();
        let mut order = SettingsOrder::builder();
        for &(id, value) in &self.settings {
            let id = match id {
                1 => {
                    b.header_table_size(value);
                    SettingId::HeaderTableSize
                }
                2 => {
                    b.enable_push(value != 0);
                    SettingId::EnablePush
                }
                3 => {
                    b.max_concurrent_streams(value);
                    SettingId::MaxConcurrentStreams
                }
                // Out-of-range values are protocol errors the client's own server side rejects;
                // `http2` asserts on them, so they are dropped.
                4 if value <= MAX_WINDOW => {
                    b.initial_window_size(value);
                    SettingId::InitialWindowSize
                }
                5 if MAX_FRAME_SIZE_RANGE.contains(&value) => {
                    b.max_frame_size(value);
                    SettingId::MaxFrameSize
                }
                6 => {
                    b.max_header_list_size(value);
                    SettingId::MaxHeaderListSize
                }
                8 => {
                    b.enable_connect_protocol(value != 0);
                    SettingId::EnableConnectProtocol
                }
                9 => {
                    b.no_rfc7540_priorities(value != 0);
                    SettingId::NoRfc7540Priorities
                }
                _ => continue,
            };
            order = order.push(id);
        }
        b.settings_order(order.build());
        if let Some(increment) = self.window_update.filter(|&i| i > 0) {
            b.initial_connection_window_size(
                DEFAULT_CONN_WINDOW
                    .saturating_add(increment)
                    .min(MAX_WINDOW),
            );
        }
        let kept: Vec<(u32, WirePriority)> = self
            .priorities
            .iter()
            .copied()
            .filter(|&(id, _)| id != 0 && id <= MAX_PRIORITY_STREAM)
            .collect();
        if let Some(max_id) = kept.iter().map(|&(id, _)| id).max() {
            let frames = kept
                .iter()
                .map(|&(id, p)| Priority::new(StreamId::from(id), stream_dependency(p)));
            b.priorities(Priorities::builder().extend(frames).build());
            b.initial_stream_id(first_stream_after(max_id));
        }
        if let Some(p) = self.headers_priority {
            b.headers_stream_dependency(stream_dependency(p));
        }
        let pseudo: Vec<PseudoId> = self
            .pseudo_order
            .iter()
            .filter_map(|name| match name.as_str() {
                ":method" => Some(PseudoId::Method),
                ":scheme" => Some(PseudoId::Scheme),
                ":authority" => Some(PseudoId::Authority),
                ":path" => Some(PseudoId::Path),
                ":protocol" => Some(PseudoId::Protocol),
                _ => None,
            })
            .collect();
        if !pseudo.is_empty() {
            b.headers_pseudo_order(PseudoOrder::builder().extend(pseudo).build());
        }
        b
    }

    /// Akamai HTTP/2 fingerprint string of this spec.
    pub(crate) fn akamai(&self) -> String {
        let settings: Vec<String> = self
            .settings
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect();
        let priorities: Vec<String> = self
            .priorities
            .iter()
            .map(|(id, p)| {
                format!(
                    "{id}:{}:{}:{}",
                    u8::from(p.exclusive),
                    p.dependency,
                    u16::from(p.weight) + 1
                )
            })
            .collect();
        let pseudo: Vec<String> = self
            .pseudo_order
            .iter()
            .filter_map(|p| p.chars().nth(1).map(|c| c.to_string()))
            .collect();
        format!(
            "{}|{}|{}|{}",
            settings.join(";"),
            self.window_update.unwrap_or(0),
            if priorities.is_empty() {
                "0".to_owned()
            } else {
                priorities.join(",")
            },
            pseudo.join(",")
        )
    }
}

fn stream_dependency(p: WirePriority) -> StreamDependency {
    StreamDependency::new(StreamId::from(p.dependency), p.weight, p.exclusive)
}

/// Reads the client's HTTP/2 connection start from `io` and returns what it parsed plus every
/// byte read (to be replayed to the HTTP/2 server). `None` when the bytes are not an HTTP/2
/// preface followed by SETTINGS. Read errors end the tap; the bytes read so far are returned.
pub(crate) async fn tap_client_h2<R: AsyncRead + Unpin>(io: &mut R) -> (Option<H2Spec>, Vec<u8>) {
    let mut raw = Vec::with_capacity(1024);
    let mut spec = H2Spec::default();
    let mut seen_settings = false;
    let mut pos = 0usize; // parse offset into `raw`
    let mut deadline = Instant::now() + PREFACE_TIMEOUT;
    loop {
        if pos == 0 {
            let n = raw.len().min(PREFACE.len());
            if raw[..n] != PREFACE[..n] {
                return (None, raw);
            }
            if n == PREFACE.len() {
                pos = n;
            }
        }
        if pos > 0 {
            while let Some((ty, flags, stream, payload)) = next_frame(&raw[pos..]) {
                pos += 9 + payload.len();
                match ty {
                    FRAME_SETTINGS if stream == 0 && flags & FLAG_ACK == 0 && !seen_settings => {
                        spec.settings = payload
                            .as_chunks::<6>()
                            .0
                            .iter()
                            .map(|c| {
                                (
                                    u16::from_be_bytes([c[0], c[1]]),
                                    u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                                )
                            })
                            .collect();
                        seen_settings = true;
                        deadline = Instant::now() + HEADERS_WAIT;
                    }
                    FRAME_WINDOW_UPDATE if stream == 0 && payload.len() == 4 => {
                        let inc =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        spec.window_update = Some(inc & 0x7fff_ffff);
                    }
                    FRAME_PRIORITY if payload.len() == 5 => {
                        spec.priorities.push((stream, wire_priority(payload)));
                    }
                    FRAME_HEADERS => {
                        parse_headers(&mut spec, flags, payload);
                        return (seen_settings.then_some(spec), raw);
                    }
                    _ => {}
                }
            }
        }
        if raw.len() >= MAX_TAP_BYTES {
            break;
        }
        match tokio::time::timeout_at(deadline, io.read_buf(&mut raw)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => break,
        }
    }
    (seen_settings.then_some(spec), raw)
}

/// Next complete frame in `buf`: `(type, flags, stream id, payload)`.
fn next_frame(buf: &[u8]) -> Option<(u8, u8, u32, &[u8])> {
    if buf.len() < 9 {
        return None;
    }
    let len = (usize::from(buf[0]) << 16) | (usize::from(buf[1]) << 8) | usize::from(buf[2]);
    let payload = buf.get(9..9 + len)?;
    let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
    Some((buf[3], buf[4], stream, payload))
}

fn wire_priority(b: &[u8]) -> WirePriority {
    let dep = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    WirePriority {
        dependency: dep & 0x7fff_ffff,
        weight: b[4],
        exclusive: dep & 0x8000_0000 != 0,
    }
}

fn parse_headers(spec: &mut H2Spec, flags: u8, payload: &[u8]) {
    let priority = flags & FLAG_PRIORITY != 0;
    // Bad padding adds nothing to the spec: the HTTP/2 server that gets the same bytes next
    // closes the connection over it.
    let Some((start, end)) = fragment(payload, flags & FLAG_PADDED != 0, priority) else {
        return;
    };
    if priority {
        spec.headers_priority = Some(wire_priority(&payload[start - 5..start]));
    }
    // A header block continued in CONTINUATION frames fails to decode at the cut; the
    // pseudo-headers come first, so the names decoded before that are kept.
    let mut decoder = loona_hpack::Decoder::new();
    let _ = decoder.decode_with_cb(&payload[start..end], |name, _| {
        if name.len() >= 2 && name[0] == b':' && name[1..].iter().all(|b| b.is_ascii_graphic()) {
            spec.pseudo_order
                .push(String::from_utf8_lossy(&name).into_owned());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Chrome 158's first client bytes after TLS (preface, SETTINGS, WINDOW_UPDATE, HEADERS for
    /// `GET https://tls.peet.ws/api/all`, headless), recorded through kage with `KAGE_FP_DUMP_DIR`.
    const CHROME_158_H2: &[u8] = include_bytes!("../../tests/fixtures/h2/chrome158-macos.h2.bin");

    #[test]
    fn chrome_tap_matches_akamai() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        let mut input = CHROME_158_H2;
        let (spec, raw) = rt.block_on(tap_client_h2(&mut input));
        let spec = spec.expect("chrome preface parses");
        assert_eq!(
            spec.akamai(),
            "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
        );
        assert_eq!(spec, H2Spec::chrome());
        assert!(
            CHROME_158_H2.starts_with(&raw),
            "tap only returns bytes it read"
        );
    }

    #[test]
    fn padded_headers_keep_priority_and_order() {
        // Priority fields, then `:method: GET`, `:scheme: https`, `:path: /` and two padding
        // octets.
        let rest = [0x80, 0, 0, 3, 9, 0x82, 0x87, 0x84, 0, 0];
        let parse = |pad: u8| {
            let mut spec = H2Spec::default();
            let payload = [&[pad][..], &rest].concat();
            parse_headers(&mut spec, FLAG_PADDED | FLAG_PRIORITY, &payload);
            spec
        };
        let spec = parse(2);
        let priority = WirePriority {
            dependency: 3,
            weight: 9,
            exclusive: true,
        };
        assert_eq!(spec.headers_priority, Some(priority));
        assert_eq!(spec.pseudo_order, [":method", ":scheme", ":path"]);
        assert_eq!(parse(6), H2Spec::default());
    }

    /// Client-controlled values outside what HTTP/2 allows must not reach `http2`'s asserts.
    #[test]
    fn invalid_client_settings_do_not_panic() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let spec = H2Spec {
            settings: vec![(4, u32::MAX), (5, 0), (5, 1 << 30)],
            window_update: Some(MAX_WINDOW),
            ..H2Spec::default()
        };
        let (io, _peer) = tokio::io::duplex(1 << 16);
        let handshake = rt.block_on(spec.client_builder().handshake::<_, bytes::Bytes>(io));
        assert!(handshake.is_ok());
    }

    /// The stream id of the first request a client built from `priorities` opens.
    fn first_stream(priorities: Vec<(u32, WirePriority)>) -> u32 {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let spec = H2Spec {
            priorities,
            ..H2Spec::default()
        };
        let (io, _peer) = tokio::io::duplex(1 << 16);
        rt.block_on(async {
            let (mut client, conn) = spec
                .client_builder()
                .handshake::<_, bytes::Bytes>(io)
                .await
                .expect("handshake");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = http::Request::get("https://a.test/")
                .body(())
                .expect("request");
            let (resp, _send) = client.send_request(req, true).expect("send");
            resp.stream_id().as_u32()
        })
    }

    fn prio(dependency: u32, weight: u8) -> WirePriority {
        WirePriority {
            dependency,
            weight,
            exclusive: false,
        }
    }

    #[test]
    fn priority_frames_move_first_request_past_them() {
        let p0 = prio(0, 200);
        let got = first_stream(vec![
            (3, p0),
            (5, p0),
            (7, p0),
            (9, prio(7, 0)),
            (11, prio(3, 0)),
            (13, p0),
        ]);
        assert_eq!(got, 15);
    }

    #[test]
    fn even_priority_stream_rounds_to_next_odd() {
        assert_eq!(first_stream(vec![(12, prio(0, 1))]), 15);
    }

    #[test]
    fn priority_near_stream_id_limit_is_dropped() {
        assert_eq!(first_stream(vec![((1 << 31) - 2, prio(0, 1))]), 1);
    }

    #[test]
    fn non_h2_bytes_are_returned() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        let mut input: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let (spec, raw) = rt.block_on(tap_client_h2(&mut input));
        assert!(spec.is_none());
        assert_eq!(raw, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    }

    #[test]
    fn akamai_handles_short_and_non_ascii_pseudo_headers_without_panic() {
        let spec = H2Spec {
            pseudo_order: vec![
                ":".to_owned(),
                ":\u{FFFD}".to_owned(),
                ":é".to_owned(),
                ":method".to_owned(),
            ],
            ..Default::default()
        };
        let ak = spec.akamai();
        assert!(ak.ends_with("|\u{FFFD},é,m"), "got {ak}");
    }
}

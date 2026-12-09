//! HTTP/3 client behaviour that varies between browsers: SETTINGS order and GREASE, unidirectional
//! stream order, extra control frames, pseudo-header order and Huffman use.

use serde::{Deserialize, Serialize};

use crate::varint;

pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
pub const SETTINGS_H3_DATAGRAM: u64 = 0x33;

/// One SETTINGS parameter in send order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingEntry {
    Known {
        id: u64,
        value: u64,
    },
    /// A reserved id (`0x1f * N + 0x21`), fresh per connection.
    Grease {
        value: u64,
    },
}

/// A unidirectional stream the client opens at connection start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UniKind {
    Control,
    QpackEncoder,
    QpackDecoder,
    Grease,
}

/// A frame written on the control stream after SETTINGS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtraFrame {
    Grease {
        len: usize,
    },
    Raw {
        ty: u64,
        #[serde(with = "hex")]
        payload: Vec<u8>,
    },
}

/// See the module docs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSpec {
    pub settings: Vec<SettingEntry>,
    pub uni_order: Vec<UniKind>,
    pub control_extra: Vec<ExtraFrame>,
    pub pseudo_order: Vec<String>,
    pub huffman: bool,
    /// Priority field value (RFC 9218) sent in a PRIORITY_UPDATE frame on the control stream
    /// before each request, as the client did for its first request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_update: Option<String>,
}

fn pseudo(order: &[&str]) -> Vec<String> {
    order.iter().map(|s| (*s).to_owned()).collect()
}

impl ClientSpec {
    /// Plain client without dynamic-table use: Repeater raw, Intruder and kage-api.
    pub fn raw() -> Self {
        Self {
            settings: vec![
                SettingEntry::Known {
                    id: SETTINGS_QPACK_MAX_TABLE_CAPACITY,
                    value: 0,
                },
                SettingEntry::Known {
                    id: SETTINGS_QPACK_BLOCKED_STREAMS,
                    value: 0,
                },
            ],
            uni_order: vec![
                UniKind::Control,
                UniKind::QpackEncoder,
                UniKind::QpackDecoder,
            ],
            control_extra: Vec::new(),
            pseudo_order: pseudo(&[":method", ":scheme", ":authority", ":path"]),
            huffman: false,
            priority_update: None,
        }
    }

    /// Firefox's published HTTP/3 shape; only a fallback until a real capture exists.
    pub fn firefox_like() -> Self {
        Self {
            settings: vec![
                SettingEntry::Known {
                    id: SETTINGS_QPACK_MAX_TABLE_CAPACITY,
                    value: 65_536,
                },
                SettingEntry::Known {
                    id: SETTINGS_QPACK_BLOCKED_STREAMS,
                    value: 20,
                },
                SettingEntry::Known {
                    id: SETTINGS_H3_DATAGRAM,
                    value: 1,
                },
                SettingEntry::Grease { value: 0 },
            ],
            uni_order: vec![
                UniKind::Control,
                UniKind::QpackEncoder,
                UniKind::QpackDecoder,
            ],
            control_extra: Vec::new(),
            pseudo_order: pseudo(&[":method", ":path", ":authority", ":scheme"]),
            huffman: true,
            priority_update: None,
        }
    }

    /// Value of a known setting.
    pub fn setting(&self, id: u64) -> Option<u64> {
        self.settings.iter().find_map(|s| match s {
            SettingEntry::Known { id: i, value } if *i == id => Some(*value),
            _ => None,
        })
    }

    /// Rebuilds a spec from what a client sent; `None` without a parsable SETTINGS frame.
    pub fn from_capture(c: &ClientH3Capture) -> Option<Self> {
        let mut p = &c.control[..];
        if varint::take(&mut p)? != 0x00 {
            return None;
        }
        let (ty, payload) = take_frame(&mut p)?;
        if ty != super::frame::SETTINGS {
            return None;
        }
        let settings = parse_settings(payload)?;
        let mut control_extra = Vec::new();
        let mut priority_update = None;
        while let Some((ty, payload)) = take_frame(&mut p) {
            if is_grease_id(ty) {
                control_extra.push(ExtraFrame::Grease { len: payload.len() });
            } else if ty == super::frame::PRIORITY_UPDATE_REQUEST {
                let mut q = payload;
                if priority_update.is_none() && varint::take(&mut q).is_some() {
                    priority_update = Some(String::from_utf8_lossy(q).into_owned());
                }
            } else if !matches!(
                ty,
                super::frame::GOAWAY
                    | super::frame::PRIORITY_UPDATE_REQUEST
                    | super::frame::PRIORITY_UPDATE_PUSH
            ) {
                control_extra.push(ExtraFrame::Raw {
                    ty,
                    payload: payload.to_vec(),
                });
            }
        }
        let uni_order = c
            .uni_types
            .iter()
            .filter_map(|t| match *t {
                0x00 => Some(UniKind::Control),
                0x02 => Some(UniKind::QpackEncoder),
                0x03 => Some(UniKind::QpackDecoder),
                t if is_grease_id(t) => Some(UniKind::Grease),
                _ => None,
            })
            .collect::<Vec<_>>();
        let uni_order = if uni_order.contains(&UniKind::Control) {
            uni_order
        } else {
            Self::raw().uni_order
        };
        let pseudo_order: Vec<String> = c
            .first_fields
            .iter()
            .filter(|f| f.starts_with(':'))
            .cloned()
            .collect();
        Some(Self {
            settings,
            uni_order,
            control_extra,
            pseudo_order: if pseudo_order.is_empty() {
                Self::raw().pseudo_order
            } else {
                pseudo_order
            },
            huffman: c.literal_huffman,
            priority_update,
        })
    }
}

/// Reserved HTTP/3 frame, stream and setting ids are `0x1f * N + 0x21`.
pub fn is_grease_id(id: u64) -> bool {
    id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
}

/// A fresh reserved id for settings, frames or stream types.
pub fn random_grease_id() -> u64 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("OS random source");
    // Keep N small enough that the id stays well inside the varint range.
    0x1f * u64::from(u32::from_be_bytes(b) & 0x0fff_ffff) + 0x21
}

fn take_frame<'a>(p: &mut &'a [u8]) -> Option<(u64, &'a [u8])> {
    let mut q = *p;
    let ty = varint::take(&mut q)?;
    let len = usize::try_from(varint::take(&mut q)?).ok()?;
    let payload = q.get(..len)?;
    *p = &q[len..];
    Some((ty, payload))
}

/// Parses a SETTINGS payload in wire order, mapping reserved ids to [`SettingEntry::Grease`].
/// Rejects duplicate setting identifiers and HTTP/2-reserved identifiers `0x02..=0x05` (RFC 9114 §7.2.4.1).
pub fn parse_settings(mut p: &[u8]) -> Option<Vec<SettingEntry>> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while !p.is_empty() {
        let id = varint::take(&mut p)?;
        let value = varint::take(&mut p)?;
        if matches!(id, 0x02..=0x05) || !seen.insert(id) {
            return None;
        }
        out.push(if is_grease_id(id) {
            SettingEntry::Grease { value }
        } else {
            SettingEntry::Known { id, value }
        });
    }
    Some(out)
}

/// What a client sent at HTTP/3 connection start (server-side capture).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientH3Capture {
    /// First bytes (at most 4096) of the client's control stream, including the type byte.
    #[serde(with = "hex")]
    pub control: Vec<u8>,
    /// Client unidirectional stream types in stream-id order.
    pub uni_types: Vec<u64>,
    /// Field names of the first request in decoded order.
    pub first_fields: Vec<String>,
    /// Whether the first request used Huffman-coded literals.
    pub literal_huffman: bool,
}

impl ClientH3Capture {
    /// SETTINGS as `id=value` pairs joined by commas, GREASE ids shown as `GREASE`.
    pub fn settings_text(&self) -> String {
        settings_text_of(&self.control)
    }
}

/// See [`ClientH3Capture::settings_text`]; takes the control-stream prefix.
pub fn settings_text_of(control: &[u8]) -> String {
    let mut p = control;
    let settings = (|| {
        if varint::take(&mut p)? != 0 {
            return None;
        }
        let (ty, payload) = take_frame(&mut p)?;
        (ty == super::frame::SETTINGS).then(|| parse_settings(payload))?
    })();
    settings
        .unwrap_or_default()
        .iter()
        .map(|s| match s {
            SettingEntry::Known { id, value } => format!("{id}={value}"),
            SettingEntry::Grease { value } => format!("GREASE={value}"),
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_round_trip() {
        let grease = random_grease_id();
        assert!(is_grease_id(grease));
        let mut control = vec![0x00];
        let mut settings = Vec::new();
        for (id, v) in [
            (0x01u64, 65_536u64),
            (0x06, 262_144),
            (0x07, 100),
            (grease, 7),
        ] {
            varint::put(&mut settings, id);
            varint::put(&mut settings, v);
        }
        varint::put(&mut control, 0x04);
        varint::put(&mut control, settings.len() as u64);
        control.extend_from_slice(&settings);
        // GREASE frame, then a PRIORITY_UPDATE that must be dropped.
        varint::put(&mut control, grease);
        control.extend_from_slice(&[2, 0xaa, 0xbb]);
        varint::put(&mut control, 0xf0700);
        control.push(7);
        control.extend_from_slice(b"\x00u=0, i");
        let cap = ClientH3Capture {
            control,
            uni_types: vec![0x00, 0x02, 0x03, grease],
            first_fields: [":method", ":authority", ":scheme", ":path", "user-agent"]
                .map(String::from)
                .to_vec(),
            literal_huffman: true,
        };
        let spec = ClientSpec::from_capture(&cap).expect("parses");
        assert_eq!(spec.settings[3], SettingEntry::Grease { value: 7 });
        assert_eq!(spec.setting(0x06), Some(262_144));
        assert_eq!(spec.control_extra, [ExtraFrame::Grease { len: 2 }]);
        assert_eq!(spec.priority_update.as_deref(), Some("u=0, i"));
        assert_eq!(spec.uni_order.last(), Some(&UniKind::Grease));
        assert_eq!(
            spec.pseudo_order,
            [":method", ":authority", ":scheme", ":path"]
        );
        assert!(spec.huffman);
        assert_eq!(cap.settings_text(), "1=65536,6=262144,7=100,GREASE=7");
    }
}

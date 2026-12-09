//! Length-prefixed message framing of gRPC, gRPC-Web (`-text` too) and Connect streams.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

const HEADER: usize = 5;

/// Frames each message with flag 0 and a 4-byte big-endian length.
pub fn encode_frames(msgs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msgs.iter().map(|m| m.len() + HEADER).sum());
    for m in msgs {
        out.push(0);
        out.extend_from_slice(&(m.len() as u32).to_be_bytes());
        out.extend_from_slice(m);
    }
    out
}

/// Splits `body` into `(flag, payload)` frames. With `partial`, a short last frame is
/// dropped (the body was truncated); otherwise it is an error.
fn split(body: &[u8], partial: bool) -> Result<Vec<(u8, &[u8])>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let Some(h) = i.checked_add(HEADER).and_then(|end| body.get(i..end)) else {
            if partial {
                break;
            }
            return Err("truncated gRPC frame".into());
        };
        let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let payload_start = i + HEADER;
        let Some(payload_end) = payload_start.checked_add(len) else {
            if partial {
                break;
            }
            return Err("truncated gRPC frame".into());
        };
        let Some(payload) = body.get(payload_start..payload_end) else {
            if partial {
                break;
            }
            return Err("truncated gRPC frame".into());
        };
        out.push((h[0], payload));
        i = payload_end;
    }
    Ok(out)
}

/// Whether `raw` is exactly a sequence of data (`0x00`) and trailer (`0x80`) frames.
pub fn is_framed(raw: &[u8]) -> bool {
    let mut i = 0;
    while i < raw.len() {
        let Some(h) = i.checked_add(HEADER).and_then(|end| raw.get(i..end)) else {
            return false;
        };
        if h[0] != 0x00 && h[0] != 0x80 {
            return false;
        }
        let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        let Some(next) = i.checked_add(HEADER).and_then(|s| s.checked_add(len)) else {
            return false;
        };
        if next > raw.len() {
            return false;
        }
        i = next;
    }
    i == raw.len() && !raw.is_empty()
}

/// Decoded data messages and gRPC-Web trailers (lowercase names) of a gRPC body.
pub type Frames = (Vec<Vec<u8>>, Vec<(String, String)>);

/// Decodes a gRPC or gRPC-Web body: flag `0x00` data, `0x80` a gRPC-Web trailer block.
pub fn decode_frames(body: &[u8]) -> Result<Frames, String> {
    decode_frames_with(body, false)
}

/// [`decode_frames`] that drops a short last frame of a truncated body.
pub fn decode_frames_partial(body: &[u8]) -> Result<Frames, String> {
    decode_frames_with(body, true)
}

fn decode_frames_with(body: &[u8], partial: bool) -> Result<Frames, String> {
    let mut msgs = Vec::new();
    let mut trailers = Vec::new();
    for (flag, payload) in split(body, partial)? {
        match flag {
            0x00 => msgs.push(payload.to_vec()),
            0x80 => trailers.extend(parse_trailer_block(payload)),
            0x01 | 0x81 => {
                return Err("compressed gRPC message (grpc-encoding) is not supported".into());
            }
            other => return Err(format!("unknown gRPC frame flag 0x{other:02x}")),
        }
    }
    Ok((msgs, trailers))
}

/// Parses `name:value\r\n` (or `\n`) lines of a gRPC-Web trailer frame.
pub fn parse_trailer_block(payload: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(payload)
        .split('\n')
        .filter_map(|line| {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            (!k.is_empty()).then(|| (k.to_ascii_lowercase(), v.trim_start().to_owned()))
        })
        .collect()
}

/// Encodes a gRPC-Web trailer frame (`0x80`) from `pairs`.
pub fn encode_trailer_frame(pairs: &[(String, String)]) -> Vec<u8> {
    let block: String = pairs.iter().map(|(k, v)| format!("{k}:{v}\r\n")).collect();
    let mut out = vec![0x80];
    out.extend_from_slice(&(block.len() as u32).to_be_bytes());
    out.extend_from_slice(block.as_bytes());
    out
}

/// Base64 of a `-text` body.
pub fn text_encode(frames: &[u8]) -> String {
    STANDARD.encode(frames)
}

/// Decodes a `-text` body; each 4-character group decodes alone, so `=` padding between
/// separately encoded frames is accepted.
pub fn text_decode(body: &[u8]) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid grpc-web-text body: length is not a multiple of 4".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for group in clean.chunks(4) {
        STANDARD
            .decode_vec(group, &mut out)
            .map_err(|e| format!("invalid grpc-web-text body: {e}"))?;
    }
    Ok(out)
}

/// Decoded Connect streaming envelopes: data messages and the end-stream JSON (flag `0x02`).
pub fn decode_connect_envelopes(body: &[u8]) -> Result<(Vec<Vec<u8>>, Option<Value>), String> {
    let mut msgs = Vec::new();
    let mut end = None;
    for (flag, payload) in split(body, false)? {
        match flag {
            0x00 => msgs.push(payload.to_vec()),
            0x02 => {
                end = Some(
                    serde_json::from_slice(payload)
                        .map_err(|e| format!("invalid Connect end-stream JSON: {e}"))?,
                );
            }
            f if f & 0x01 != 0 => {
                return Err(
                    "compressed Connect message (connect-content-encoding) is not supported".into(),
                );
            }
            other => return Err(format!("unknown Connect envelope flag 0x{other:02x}")),
        }
    }
    Ok((msgs, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_and_trailer_frames() {
        let mut body = encode_frames(&[b"\x0a\x03abc".to_vec()]);
        body.extend_from_slice(&[0x80, 0, 0, 0, 0x0f]);
        body.extend_from_slice(b"grpc-status:0\r\n");
        let (msgs, trailers) = decode_frames(&body).unwrap();
        assert_eq!(msgs, vec![b"\x0a\x03abc".to_vec()]);
        assert_eq!(trailers, vec![("grpc-status".to_owned(), "0".to_owned())]);
        assert_eq!(encode_trailer_frame(&trailers), body[10..]);
    }

    #[test]
    fn errors() {
        assert_eq!(
            decode_frames(&[0, 0, 0, 0, 5, 1]).unwrap_err(),
            "truncated gRPC frame"
        );
        assert!(
            decode_frames(&[1, 0, 0, 0, 0])
                .unwrap_err()
                .contains("compressed")
        );
        assert_eq!(
            decode_frames_partial(&[0, 0, 0, 0, 1, 7, 0, 0]).unwrap().0,
            vec![vec![7]]
        );
    }

    #[test]
    fn framed_detection() {
        let mut body = encode_frames(&[vec![1, 2]]);
        assert!(is_framed(&body));
        body.extend_from_slice(&encode_trailer_frame(&[("grpc-status".into(), "0".into())]));
        assert!(is_framed(&body));
        assert!(!is_framed(&body[..body.len() - 1]), "short last frame");
        assert!(!is_framed(&[0x0a, 0x03, b'a', b'b', b'c']), "bare message");
        assert!(!is_framed(&[]));
    }

    #[test]
    fn text_with_padding_between_frames() {
        let a = encode_frames(&[vec![1, 2]]);
        let b = encode_trailer_frame(&[("grpc-status".into(), "0".into())]);
        let body = format!("{}{}", text_encode(&a), text_encode(&b));
        assert!(body[..12].ends_with('='), "first frame is padded: {body}");
        let raw = text_decode(body.as_bytes()).unwrap();
        let (msgs, trailers) = decode_frames(&raw).unwrap();
        assert_eq!(msgs, vec![vec![1, 2]]);
        assert_eq!(trailers[0].1, "0");
    }
}

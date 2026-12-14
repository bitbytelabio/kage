//! Length-prefixed message framing of gRPC, gRPC-Web (`-text` too) and Connect streams.

use std::io::Read;
use std::io::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

const HEADER: usize = 5;

/// Largest decompressed gRPC message accepted.
pub const MAX_MESSAGE: usize = 16 << 20;

/// The `grpc-accept-encoding` kage sends: every message coding it decodes.
pub const ACCEPT_ENCODING: &str = "identity,gzip,deflate,zstd";

/// A gRPC message coding (`grpc-encoding`, `connect-content-encoding`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Identity,
    Gzip,
    /// zlib, as gRPC names it "deflate".
    Deflate,
    Zstd,
}

impl Compression {
    /// Case-insensitive `identity`, `gzip`, `deflate` or `zstd`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "identity" => Some(Self::Identity),
            "gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            "zstd" => Some(Self::Zstd),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Zstd => "zstd",
        }
    }

    pub fn compress(self, data: &[u8]) -> Result<Vec<u8>, String> {
        let err = |e: std::io::Error| format!("{} compression failed: {e}", self.name());
        match self {
            Self::Identity => Ok(data.to_vec()),
            Self::Gzip => {
                let mut w =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                w.write_all(data).map_err(err)?;
                w.finish().map_err(err)
            }
            Self::Deflate => {
                let mut w =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                w.write_all(data).map_err(err)?;
                w.finish().map_err(err)
            }
            Self::Zstd => zstd::stream::encode_all(data, 3).map_err(err),
        }
    }

    /// Decompresses `data`; output larger than `max` bytes is an error.
    pub fn decompress(self, data: &[u8], max: usize) -> Result<Vec<u8>, String> {
        let err = |e: std::io::Error| format!("invalid {} gRPC message: {e}", self.name());
        let reader: Box<dyn Read + '_> = match self {
            Self::Identity => Box::new(data),
            Self::Gzip => Box::new(flate2::read::GzDecoder::new(data)),
            Self::Deflate => Box::new(flate2::read::ZlibDecoder::new(data)),
            Self::Zstd => {
                let mut d = zstd::stream::read::Decoder::with_buffer(data).map_err(err)?;
                d.window_log_max(27).map_err(err)?;
                Box::new(d)
            }
        };
        let mut out = Vec::new();
        reader
            .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
            .read_to_end(&mut out)
            .map_err(err)?;
        if out.len() > max {
            return Err(format!("decompressed gRPC message exceeds {max} bytes"));
        }
        Ok(out)
    }
}

/// The coding a compressed frame names: `None` or `identity` is an error, as is an unknown name.
fn frame_coding(encoding: Option<&str>) -> Result<Compression, String> {
    let name = encoding.map(str::trim).filter(|n| !n.is_empty());
    match name.map(|n| (n, Compression::parse(n))) {
        None | Some((_, Some(Compression::Identity))) => {
            Err("compressed gRPC message without a grpc-encoding header".into())
        }
        Some((_, Some(c))) => Ok(c),
        Some((n, None)) => Err(format!("unsupported grpc-encoding {n}")),
    }
}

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

/// Frames each message, compressed with flag 1 unless `c` is [`Compression::Identity`].
pub fn encode_frames_with(msgs: &[Vec<u8>], c: Compression) -> Result<Vec<u8>, String> {
    if c == Compression::Identity {
        return Ok(encode_frames(msgs));
    }
    let mut out = Vec::new();
    for m in msgs {
        let z = c.compress(m)?;
        out.push(1);
        out.extend_from_slice(&(z.len() as u32).to_be_bytes());
        out.extend_from_slice(&z);
    }
    Ok(out)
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

/// Whether `raw` is exactly a sequence of data (`0x00`, compressed `0x01`) and trailer (`0x80`,
/// `0x81`) frames.
pub fn is_framed(raw: &[u8]) -> bool {
    let mut i = 0;
    while i < raw.len() {
        let Some(h) = i.checked_add(HEADER).and_then(|end| raw.get(i..end)) else {
            return false;
        };
        if !matches!(h[0], 0x00 | 0x01 | 0x80 | 0x81) {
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

/// Decodes a gRPC or gRPC-Web body: flag `0x00` data, `0x80` a gRPC-Web trailer block, and
/// their compressed forms (`0x01`, `0x81`) decoded per `encoding` (the `grpc-encoding` header).
pub fn decode_frames(body: &[u8], encoding: Option<&str>) -> Result<Frames, String> {
    decode_frames_with(body, false, encoding)
}

/// Decompresses a body's frames under one budget: all of them together yield at most
/// [`MAX_MESSAGE`] bytes, however many small compressed frames the body packs.
fn budget(encoding: Option<&str>) -> impl FnMut(&[u8]) -> Result<Vec<u8>, String> + '_ {
    let mut left = MAX_MESSAGE;
    move |payload| {
        let out = frame_coding(encoding)?
            .decompress(payload, left)
            .map_err(|e| {
                if e.contains("exceeds") {
                    format!("decompressed gRPC messages exceed {MAX_MESSAGE} bytes")
                } else {
                    e
                }
            })?;
        left -= out.len();
        Ok(out)
    }
}

/// [`decode_frames`] that drops a short last frame of a truncated body.
pub fn decode_frames_partial(body: &[u8], encoding: Option<&str>) -> Result<Frames, String> {
    decode_frames_with(body, true, encoding)
}

fn decode_frames_with(
    body: &[u8],
    partial: bool,
    encoding: Option<&str>,
) -> Result<Frames, String> {
    let mut msgs = Vec::new();
    let mut trailers = Vec::new();
    let mut inflate = budget(encoding);
    for (flag, payload) in split(body, partial)? {
        match flag {
            0x00 => msgs.push(payload.to_vec()),
            0x80 => trailers.extend(parse_trailer_block(payload)),
            0x01 => msgs.push(inflate(payload)?),
            0x81 => {
                let block = inflate(payload)?;
                trailers.extend(parse_trailer_block(&block));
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
    text_decode_with(body, false)
}

/// [`text_decode`] that drops trailing base64 bytes past the last 4-character boundary of a
/// truncated body.
pub fn text_decode_partial(body: &[u8]) -> Result<Vec<u8>, String> {
    text_decode_with(body, true)
}

fn text_decode_with(body: &[u8], partial: bool) -> Result<Vec<u8>, String> {
    let mut clean: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if partial {
        let len = clean.len();
        clean.truncate(len - (len % 4));
    } else if !clean.len().is_multiple_of(4) {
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

/// Decoded Connect streaming envelopes: data messages and the end-stream JSON (flag `0x02`);
/// compressed envelopes (`0x01`, `0x03`) decode per `encoding` (`connect-content-encoding`).
pub fn decode_connect_envelopes(
    body: &[u8],
    encoding: Option<&str>,
) -> Result<(Vec<Vec<u8>>, Option<Value>), String> {
    let mut msgs = Vec::new();
    let mut end = None;
    let end_json = |payload: &[u8]| -> Result<Value, String> {
        serde_json::from_slice(payload).map_err(|e| format!("invalid Connect end-stream JSON: {e}"))
    };
    let mut inflate = budget(encoding);
    for (flag, payload) in split(body, false)? {
        match flag {
            0x00 => msgs.push(payload.to_vec()),
            0x01 => msgs.push(inflate(payload)?),
            0x02 => end = Some(end_json(payload)?),
            0x03 => {
                end = Some(end_json(&inflate(payload)?)?);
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
        let (msgs, trailers) = decode_frames(&body, None).unwrap();
        assert_eq!(msgs, vec![b"\x0a\x03abc".to_vec()]);
        assert_eq!(trailers, vec![("grpc-status".to_owned(), "0".to_owned())]);
        assert_eq!(encode_trailer_frame(&trailers), body[10..]);
    }

    #[test]
    fn errors() {
        assert_eq!(
            decode_frames(&[0, 0, 0, 0, 5, 1], None).unwrap_err(),
            "truncated gRPC frame"
        );
        assert_eq!(
            decode_frames(&[1, 0, 0, 0, 0], Some("snappy")).unwrap_err(),
            "unsupported grpc-encoding snappy"
        );
        assert_eq!(
            decode_frames_partial(&[0, 0, 0, 0, 1, 7, 0, 0], None)
                .unwrap()
                .0,
            vec![vec![7]]
        );
    }

    #[test]
    fn compressed_frames_round_trip() {
        let msgs = vec![b"\x0a\x05hello".to_vec(), vec![7; 4096]];
        for c in [Compression::Gzip, Compression::Deflate, Compression::Zstd] {
            let body = encode_frames_with(&msgs, c).unwrap();
            assert_eq!(body[0], 1, "{} frames carry the compressed flag", c.name());
            assert!(is_framed(&body));
            let (got, trailers) = decode_frames(&body, Some(c.name())).unwrap();
            assert_eq!(got, msgs, "{}", c.name());
            assert!(trailers.is_empty());
        }
        let mut trailer = vec![0x81];
        let z = Compression::Gzip.compress(b"grpc-status:0\r\n").unwrap();
        trailer.extend_from_slice(&(z.len() as u32).to_be_bytes());
        trailer.extend_from_slice(&z);
        let (_, trailers) = decode_frames(&trailer, Some("GZIP")).unwrap();
        assert_eq!(trailers, vec![("grpc-status".to_owned(), "0".to_owned())]);
    }

    #[test]
    fn compressed_without_encoding_is_an_error() {
        let body = encode_frames_with(&[vec![1, 2, 3]], Compression::Gzip).unwrap();
        for enc in [None, Some("identity")] {
            assert_eq!(
                decode_frames(&body, enc).unwrap_err(),
                "compressed gRPC message without a grpc-encoding header"
            );
        }
        let bomb = Compression::Zstd.compress(&[0; 64]).unwrap();
        assert_eq!(
            Compression::Zstd.decompress(&bomb, 63).unwrap_err(),
            "decompressed gRPC message exceeds 63 bytes"
        );
    }

    #[test]
    fn small_compressed_frames_share_one_budget() {
        // 17 frames of 1 MiB each: every frame is small, together they pass 16 MiB.
        let msgs = vec![vec![0u8; 1 << 20]; 17];
        let body = encode_frames_with(&msgs, Compression::Zstd).unwrap();
        let err = format!("decompressed gRPC messages exceed {MAX_MESSAGE} bytes");
        assert_eq!(decode_frames(&body, Some("zstd")).unwrap_err(), err);
        // Connect envelopes use the same layout (flag 0x01: compressed data).
        assert_eq!(
            decode_connect_envelopes(&body, Some("zstd")).unwrap_err(),
            err
        );
        let (ok, _) = decode_frames(
            &encode_frames_with(&msgs[..16], Compression::Zstd).unwrap(),
            Some("zstd"),
        )
        .unwrap();
        assert_eq!(ok.len(), 16);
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
        let (msgs, trailers) = decode_frames(&raw, None).unwrap();
        assert_eq!(msgs, vec![vec![1, 2]]);
        assert_eq!(trailers[0].1, "0");
    }

    #[test]
    fn text_decode_partial_salvages_complete_frames_after_non_mod4_cut() {
        let first = encode_frames(&[vec![1, 2, 3]]);
        let second = encode_frames(&[vec![4, 5, 6, 7, 8]]);
        let full = format!("{}\n{}", text_encode(&first), text_encode(&second));
        // Cut inside the second frame's base64 off a 4-byte boundary.
        let cut = &full.as_bytes()[..text_encode(&first).len() + 4]; // '\n' + 3 base64 chars
        assert!(text_decode(cut).is_err());
        let raw = text_decode_partial(cut).unwrap();
        let (msgs, trailers) = decode_frames_partial(&raw, None).unwrap();
        assert_eq!(msgs, vec![vec![1, 2, 3]]);
        assert!(trailers.is_empty());
        assert_eq!(text_decode_partial(b"ab").unwrap(), Vec::<u8>::new());
    }
}

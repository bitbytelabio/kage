//! HTTP/2 frame headers (RFC 9113 section 4.1) and the frames the client writes.

pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
// PRIORITY (2) frames are ignored.
pub const RST_STREAM: u8 = 3;
pub const SETTINGS: u8 = 4;
pub const PUSH_PROMISE: u8 = 5;
pub const PING: u8 = 6;
pub const GOAWAY: u8 = 7;
pub const WINDOW_UPDATE: u8 = 8;
pub const CONTINUATION: u8 = 9;

pub const END_STREAM: u8 = 0x1;
pub const ACK: u8 = 0x1;
pub const END_HEADERS: u8 = 0x4;
pub const PADDED: u8 = 0x8;
pub const PRIORITY_FLAG: u8 = 0x20;

pub const SETTINGS_ENABLE_PUSH: u16 = 2;
pub const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 3;
pub const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 4;
pub const SETTINGS_MAX_FRAME_SIZE: u16 = 5;

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A parsed frame; DATA and HEADERS payloads have padding and priority fields removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
    /// Payload length on the wire, padding included; flow control counts this.
    pub wire_len: usize,
}

impl Frame {
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

fn header(len: usize, kind: u8, flags: u8, stream: u32, out: &mut Vec<u8>) {
    assert!(len < (1 << 24), "frame payloads are split below 2^24");
    let len = len as u32;
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    header(payload.len(), kind, flags, stream, &mut out);
    out.extend_from_slice(payload);
    out
}

/// Takes one whole frame off the front of `buf`, if there is one.
pub fn parse(buf: &mut Vec<u8>) -> Option<Frame> {
    if buf.len() < 9 {
        return None;
    }
    let len = next_len(buf)?;
    if buf.len() < 9 + len {
        return None;
    }
    let kind = buf[3];
    let flags = buf[4];
    let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
    let mut payload: Vec<u8> = buf.drain(..9 + len).skip(9).collect();
    if matches!(kind, DATA | HEADERS) {
        let mut start = 0;
        let mut end = payload.len();
        if flags & PADDED != 0 {
            let Some(&pad) = payload.first() else {
                payload.clear();
                return Some(Frame {
                    kind,
                    flags,
                    stream,
                    payload,
                    wire_len: len,
                });
            };
            start = 1;
            let pad = usize::from(pad);
            if start + pad > end {
                payload.clear();
                return Some(Frame {
                    kind,
                    flags,
                    stream,
                    payload,
                    wire_len: len,
                });
            }
            end -= pad;
        }
        if kind == HEADERS && flags & PRIORITY_FLAG != 0 {
            if start + 5 > end {
                payload.clear();
                return Some(Frame {
                    kind,
                    flags,
                    stream,
                    payload,
                    wire_len: len,
                });
            }
            start += 5;
        }
        payload = payload
            .get(start..end)
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
    }
    Some(Frame {
        kind,
        flags,
        stream,
        payload,
        wire_len: len,
    })
}

/// Payload length of the frame at the front of `buf`, once its header has arrived.
pub fn next_len(buf: &[u8]) -> Option<usize> {
    let h = buf.get(..3)?;
    Some(usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2]))
}

pub fn settings(values: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(values.len() * 6);
    for (id, v) in values {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&v.to_be_bytes());
    }
    frame(SETTINGS, 0, 0, &payload)
}

pub fn settings_ack() -> Vec<u8> {
    frame(SETTINGS, ACK, 0, &[])
}

pub fn ping(payload: [u8; 8], ack: bool) -> Vec<u8> {
    frame(PING, if ack { ACK } else { 0 }, 0, &payload)
}

pub fn window_update(stream: u32, inc: u32) -> Vec<u8> {
    frame(WINDOW_UPDATE, 0, stream, &(inc & 0x7fff_ffff).to_be_bytes())
}

pub fn rst_stream(stream: u32, code: u32) -> Vec<u8> {
    frame(RST_STREAM, 0, stream, &code.to_be_bytes())
}

pub fn data(stream: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
    frame(
        DATA,
        if end_stream { END_STREAM } else { 0 },
        stream,
        payload,
    )
}

/// HEADERS plus as many CONTINUATION frames as `max_frame` requires, END_HEADERS on the last.
pub fn headers(stream: u32, block: &[u8], end_stream: bool, max_frame: usize) -> Vec<u8> {
    let max_frame = max_frame.max(1);
    let mut out = Vec::with_capacity(block.len() + 9 * (1 + block.len() / max_frame));
    let mut chunks = block.chunks(max_frame).peekable();
    let first = chunks.next().unwrap_or_default();
    let mut flags = if end_stream { END_STREAM } else { 0 };
    if chunks.peek().is_none() {
        flags |= END_HEADERS;
    }
    header(first.len(), HEADERS, flags, stream, &mut out);
    out.extend_from_slice(first);
    while let Some(chunk) = chunks.next() {
        let flags = if chunks.peek().is_none() {
            END_HEADERS
        } else {
            0
        };
        header(chunk.len(), CONTINUATION, flags, stream, &mut out);
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_strips_padding() {
        let mut buf = data(3, b"hi", true);
        buf.extend_from_slice(&[
            0,
            0,
            8,
            HEADERS,
            PADDED | PRIORITY_FLAG | END_HEADERS,
            0,
            0,
            0,
            5,
        ]);
        buf.extend_from_slice(&[1, 0, 0, 0, 0, 9, b'x', 0]);
        let f = parse(&mut buf).unwrap();
        assert_eq!(
            (f.kind, f.stream, f.payload.as_slice(), f.has(END_STREAM)),
            (DATA, 3, &b"hi"[..], true)
        );
        let f = parse(&mut buf).unwrap();
        assert_eq!(
            (f.kind, f.stream, f.payload.as_slice()),
            (HEADERS, 5, &b"x"[..])
        );
        assert!(buf.is_empty());
        assert_eq!(parse(&mut buf), None);
    }

    #[test]
    fn splits_headers_into_continuations() {
        let mut buf = headers(1, b"abcde", true, 2);
        let kinds: Vec<(u8, u8, usize)> = std::iter::from_fn(|| parse(&mut buf))
            .map(|f| (f.kind, f.flags, f.payload.len()))
            .collect();
        assert_eq!(
            kinds,
            [
                (HEADERS, END_STREAM, 2),
                (CONTINUATION, 0, 2),
                (CONTINUATION, END_HEADERS, 1)
            ]
        );
    }
}

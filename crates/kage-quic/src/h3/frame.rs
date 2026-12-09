//! HTTP/3 frame and stream-type constants, frame encoding and a buffered stream reader.

use bytes::{Buf, Bytes, BytesMut};
use quinn::{RecvStream, VarInt};

use super::error::H3Error;
use crate::varint;

pub const DATA: u64 = 0x00;
pub const HEADERS: u64 = 0x01;
pub const CANCEL_PUSH: u64 = 0x03;
pub const SETTINGS: u64 = 0x04;
pub const PUSH_PROMISE: u64 = 0x05;
pub const GOAWAY: u64 = 0x07;
pub const MAX_PUSH_ID: u64 = 0x0d;
pub const PRIORITY_UPDATE_REQUEST: u64 = 0xf0700;
pub const PRIORITY_UPDATE_PUSH: u64 = 0xf0701;

pub const STREAM_CONTROL: u64 = 0x00;
pub const STREAM_PUSH: u64 = 0x01;
pub const STREAM_QPACK_ENCODER: u64 = 0x02;
pub const STREAM_QPACK_DECODER: u64 = 0x03;

pub const H3_NO_ERROR: u64 = 0x100;
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
pub const H3_INTERNAL_ERROR: u64 = 0x102;
pub const H3_STREAM_CREATION_ERROR: u64 = 0x103;
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
pub const H3_FRAME_UNEXPECTED: u64 = 0x105;
pub const H3_FRAME_ERROR: u64 = 0x106;
pub const H3_ID_ERROR: u64 = 0x108;
pub const H3_SETTINGS_ERROR: u64 = 0x109;
pub const H3_MISSING_SETTINGS: u64 = 0x10a;
pub const H3_REQUEST_CANCELLED: u64 = 0x10c;
pub const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
pub const H3_MESSAGE_ERROR: u64 = 0x10e;

/// Largest control/HEADERS frame payload read into memory.
pub(crate) const MAX_FRAME: u64 = 1 << 20;

/// A QUIC application error code.
pub fn code(c: u64) -> VarInt {
    VarInt::from_u64(c).expect("HTTP/3 error codes fit a varint")
}

/// Frame header (type and length).
pub fn header(ty: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    varint::put(&mut out, ty);
    varint::put(&mut out, len as u64);
    out
}

/// A complete frame.
pub fn frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = header(ty, payload.len());
    out.extend_from_slice(payload);
    out
}

/// Buffered reader over a QUIC receive stream.
pub(crate) struct StreamReader {
    pub(crate) recv: RecvStream,
    buf: BytesMut,
}

impl StreamReader {
    pub(crate) fn new(recv: RecvStream) -> Self {
        Self {
            recv,
            buf: BytesMut::new(),
        }
    }

    /// Reads more data; `false` at end of stream.
    async fn fill(&mut self) -> Result<bool, H3Error> {
        match self.recv.read_chunk(64 * 1024, true).await? {
            Some(chunk) => {
                self.buf.extend_from_slice(&chunk.bytes);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// The next varint; `None` at a clean end of stream.
    pub(crate) async fn varint(&mut self) -> Result<Option<u64>, H3Error> {
        loop {
            if let Some((v, n)) = varint::peek(&self.buf) {
                self.buf.advance(n);
                return Ok(Some(v));
            }
            if !self.fill().await? {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(H3Error::protocol(
                        H3_FRAME_ERROR,
                        "stream ended inside a varint",
                    ))
                };
            }
        }
    }

    /// The next frame header `(type, length)`; `None` at a clean end of stream.
    pub(crate) async fn frame_header(&mut self) -> Result<Option<(u64, u64)>, H3Error> {
        let Some(ty) = self.varint().await? else {
            return Ok(None);
        };
        let len = self
            .varint()
            .await?
            .ok_or_else(|| H3Error::protocol(H3_FRAME_ERROR, "stream ended inside a frame"))?;
        Ok(Some((ty, len)))
    }

    /// Exactly `n` bytes.
    pub(crate) async fn bytes(&mut self, n: u64) -> Result<Bytes, H3Error> {
        if n > MAX_FRAME {
            return Err(H3Error::protocol(H3_FRAME_ERROR, "frame too large"));
        }
        let n = n as usize;
        while self.buf.len() < n {
            if !self.fill().await? {
                return Err(H3Error::protocol(
                    H3_FRAME_ERROR,
                    "stream ended inside a frame",
                ));
            }
        }
        Ok(self.buf.split_to(n).freeze())
    }

    /// Up to `max` bytes (at least one); errors at end of stream.
    pub(crate) async fn chunk(&mut self, max: u64) -> Result<Bytes, H3Error> {
        if self.buf.is_empty() && !self.fill().await? {
            return Err(H3Error::protocol(
                H3_FRAME_ERROR,
                "stream ended inside a frame",
            ));
        }
        let n = self
            .buf
            .len()
            .min(usize::try_from(max).unwrap_or(usize::MAX));
        Ok(self.buf.split_to(n).freeze())
    }

    /// Discards `n` bytes.
    pub(crate) async fn skip(&mut self, mut n: u64) -> Result<(), H3Error> {
        while n > 0 {
            let c = self.chunk(n).await?;
            n -= c.len() as u64;
        }
        Ok(())
    }

    /// Peeks and consumes a frame header from already-buffered bytes without awaiting more I/O.
    pub(crate) fn try_buffered_frame_header(&mut self) -> Option<(u64, u64)> {
        let mut p = &self.buf[..];
        let ty = varint::take(&mut p)?;
        let len = varint::take(&mut p)?;
        let used = self.buf.len() - p.len();
        self.buf.advance(used);
        Some((ty, len))
    }

    /// Consumes `n` already-buffered bytes without awaiting more I/O; returns `false` if fewer
    /// bytes are buffered.
    pub(crate) fn try_skip_buffered(&mut self, n: u64) -> bool {
        let Ok(n) = usize::try_from(n) else {
            return false;
        };
        if self.buf.len() < n {
            return false;
        }
        self.buf.advance(n);
        true
    }

    /// Up to `max` raw bytes (buffered first); `None` at end of stream.
    pub(crate) async fn raw(&mut self, max: usize) -> Result<Option<Bytes>, H3Error> {
        if self.buf.is_empty() && !self.fill().await? {
            return Ok(None);
        }
        let n = self.buf.len().min(max);
        Ok(Some(self.buf.split_to(n).freeze()))
    }
}

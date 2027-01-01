//! Reading HTTP/1.x responses off a (possibly pipelined) connection, and message helpers.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use kage_http::coding::{Coding, codings, mid_range};
use kage_http::framing::number;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::bytes::find;

/// Largest response (head plus body) an engine accepts.
pub const MAX_RESPONSE: usize = 10 * 1024 * 1024;

/// Earliest of `\r\n\r\n` and `\n\n`, returning `(head_end, separator_len)`.
fn find_head_end(buf: &[u8]) -> Option<(usize, usize)> {
    match (find(buf, b"\r\n\r\n"), find(buf, b"\n\n")) {
        (Some(a), Some(b)) if a <= b => Some((a, 4)),
        (Some(a), None) => Some((a, 4)),
        (_, Some(b)) => Some((b, 2)),
        (None, None) => None,
    }
}

/// Splits a raw HTTP/1 message into its start line, its headers (name, trimmed value) and the
/// offset of its body. A response's interim `1xx` heads (except `101`) are skipped. `None` when
/// the message has no blank line ending its head.
#[allow(clippy::type_complexity)]
pub fn split_message(msg: &[u8]) -> Option<(&[u8], Vec<(&[u8], &[u8])>, usize)> {
    let head_start = skip_interim(msg);
    let (rel_end, sep) = find_head_end(&msg[head_start..])?;
    let head_end = head_start + rel_end;
    let head = &msg[head_start..head_end];
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let start = lines.next().unwrap_or_default();
    let headers = lines
        .filter_map(|line| {
            let colon = line.iter().position(|&b| b == b':')?;
            Some((line[..colon].trim_ascii(), line[colon + 1..].trim_ascii()))
        })
        .collect();
    Some((start, headers, head_end + sep))
}

/// Offset of the final head of a response: past every leading interim `HTTP/1.x 1xx` head
/// except `101`, which [`read_response`] keeps in front of the final one.
pub fn skip_interim(msg: &[u8]) -> usize {
    let mut at = 0;
    while msg[at..].starts_with(b"HTTP/1.") {
        let status = status_code(&msg[at..]);
        if !(100..200).contains(&status) || status == 101 {
            break;
        }
        match find_head_end(&msg[at..]) {
            Some((end, sep)) => at += end + sep,
            None => break,
        }
    }
    at
}

/// All values of header `name` (case-insensitive) in `head`, which may lack its blank line.
pub fn headers_all<'a>(head: &'a [u8], name: &str) -> Vec<&'a [u8]> {
    let head_end = find_head_end(head).map_or(head.len(), |(end, _)| end);
    head[..head_end]
        .split(|&b| b == b'\n')
        .skip(1)
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|&b| b == b':')?;
            line[..colon]
                .trim_ascii()
                .eq_ignore_ascii_case(name.as_bytes())
                .then(|| line[colon + 1..].trim_ascii())
        })
        .collect()
}

/// The first value of header `name` (case-insensitive) in `head`, which may lack its blank line.
pub fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a [u8]> {
    headers_all(head, name).into_iter().next()
}

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("No response")]
    Eof,
    #[error("timed out reading the response")]
    Timeout,
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Protocol(String),
    #[error("Response too large - 10mb max")]
    TooLarge,
}

#[derive(Debug)]
pub struct RawResponse {
    /// Status line and headers including the blank line, after any interim `1xx` heads.
    pub head: Vec<u8>,
    /// The body with transfer and content encodings removed.
    pub body: Vec<u8>,
    /// `body` was cut while decoding (hit `MAX_RESPONSE` or compressed stream cut short).
    pub truncated: bool,
    /// A `Content-Encoding` was removed from `body` (a corrupt or unsupported one is kept).
    pub decoded: bool,
    pub close_after: bool,
    pub header_end_at: Instant,
    pub body_end_at: Instant,
}

/// The read half of a connection plus the bytes read past the last response.
pub struct ResponseReader {
    inner: Box<dyn AsyncRead + Send + Unpin>,
    buf: Vec<u8>,
    /// Read buffer of `read_size` bytes, reused for every read.
    chunk: Box<[u8]>,
    /// Bytes at the end of `buf` read by [`ResponseReader::fill_more`] and not yet reported.
    unreported: usize,
}

impl ResponseReader {
    pub fn new(inner: Box<dyn AsyncRead + Send + Unpin>, read_size: usize) -> Self {
        ResponseReader {
            inner,
            buf: Vec::new(),
            chunk: vec![0u8; read_size.max(1)].into_boxed_slice(),
            unreported: 0,
        }
    }

    /// Reads one chunk into the buffer without reporting it; 0 on EOF. Cancel-safe.
    pub async fn fill_more(&mut self) -> io::Result<usize> {
        let n = self.read_chunk().await?;
        self.unreported += n;
        Ok(n)
    }

    async fn read_chunk(&mut self) -> io::Result<usize> {
        let n = self.inner.read(&mut self.chunk).await?;
        self.buf.extend_from_slice(&self.chunk[..n]);
        Ok(n)
    }

    /// Reads one chunk, reporting it; 0 on EOF.
    async fn fill(
        &mut self,
        timeout: Duration,
        on_chunk: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<usize, ReadError> {
        let n = tokio::time::timeout(timeout, self.read_chunk())
            .await
            .map_err(|_| ReadError::Timeout)??;
        if n > 0 {
            let len = self.buf.len();
            on_chunk(&self.buf[len - n..]);
        }
        Ok(n)
    }

    /// Makes sure `buf` holds at least `want` bytes.
    async fn ensure(
        &mut self,
        want: usize,
        timeout: Duration,
        on_chunk: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<(), ReadError> {
        while self.buf.len() < want {
            if self.fill(timeout, on_chunk).await? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
        }
        Ok(())
    }

    /// Reads up to the end of the next line starting at `from`; returns the offset after `\n`.
    /// Fails with [`ReadError::TooLarge`] when the line (including `\n`) exceeds `max_len`.
    async fn line_end(
        &mut self,
        from: usize,
        max_len: usize,
        timeout: Duration,
        on_chunk: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<usize, ReadError> {
        let mut scan = from;
        loop {
            if scan < self.buf.len() {
                if let Some(i) = self.buf[scan..].iter().position(|&b| b == b'\n') {
                    let line_len = (scan - from) + i + 1;
                    if line_len > max_len {
                        return Err(ReadError::TooLarge);
                    }
                    return Ok(scan + i + 1);
                }
                scan = self.buf.len();
            }
            if self.buf.len().saturating_sub(from) > max_len {
                return Err(ReadError::TooLarge);
            }
            if self.fill(timeout, on_chunk).await? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
        }
    }

    /// Reads from the buffer and socket until EOF or `idle` without data.
    async fn read_until_idle(
        &mut self,
        idle: Duration,
        on_chunk: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<bool, ReadError> {
        loop {
            if self.buf.len() > MAX_RESPONSE {
                return Err(ReadError::TooLarge);
            }
            match self.fill(idle, on_chunk).await {
                Ok(0) => return Ok(true),
                Ok(_) => {}
                Err(ReadError::Timeout) => return Ok(false),
                Err(e) => return Err(e),
            }
        }
    }
}

/// Reads one response, leaving any bytes after it buffered for the next call.
pub async fn read_response(
    reader: &mut ResponseReader,
    head_request: bool,
    ignore_length: bool,
    timeout: Duration,
    on_chunk: &mut (dyn FnMut(&[u8]) + Send),
    log: &(dyn Fn(&str) + Send + Sync),
) -> Result<RawResponse, ReadError> {
    if reader.unreported > 0 {
        let len = reader.buf.len();
        on_chunk(&reader.buf[len - reader.unreported..]);
    }
    reader.unreported = 0;

    let mut continue_block = Vec::new();
    let (head, status) = loop {
        let head_end = loop {
            if let Some(i) = find(&reader.buf, b"\r\n\r\n") {
                break i + 4;
            }
            if reader.buf.len() + continue_block.len() > MAX_RESPONSE {
                return Err(ReadError::TooLarge);
            }
            if reader.fill(timeout, on_chunk).await? == 0 {
                return Err(if reader.buf.is_empty() && continue_block.is_empty() {
                    ReadError::Eof
                } else {
                    io::Error::from(io::ErrorKind::UnexpectedEof).into()
                });
            }
        };
        let head: Vec<u8> = reader.buf.drain(..head_end).collect();
        let status = status_code(&head);
        if (100..200).contains(&status) && status != 101 {
            continue_block.extend_from_slice(&head);
            continue;
        }
        break (head, status);
    };
    let header_end_at = Instant::now();

    let mut close_after = wants_close(&head) || status == 101;
    let has_body =
        !(head_request || status == 204 || status == 304 || (100..200).contains(&status));
    let has_chunked_te = headers_all(&head, "transfer-encoding")
        .into_iter()
        .any(|v| {
            v.split(|&b| b == b',')
                .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"chunked"))
        });
    let cls = headers_all(&head, "content-length");
    let body = if !has_body {
        Vec::new()
    } else if ignore_length {
        let eof = reader
            .read_until_idle(Duration::from_secs(5), on_chunk)
            .await?;
        close_after |= eof;
        std::mem::take(&mut reader.buf)
    } else if has_chunked_te {
        read_chunked(reader, head.len() + continue_block.len(), timeout, on_chunk).await?
    } else if !cls.is_empty() {
        let mut parsed_cl: Option<usize> = None;
        for raw_cl in cls {
            for part in raw_cl.split(|&b| b == b',') {
                let text = part.trim_ascii();
                let n = number(text, /* hex= */ false)
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| bad_length("content length", text))?;
                if let Some(prev) = parsed_cl
                    && prev != n
                {
                    return Err(ReadError::Protocol(
                        "conflicting content-length headers".to_owned(),
                    ));
                }
                parsed_cl = Some(n);
            }
        }
        let cl = parsed_cl
            .ok_or_else(|| ReadError::Protocol("can't parse content length".to_owned()))?;
        if cl.saturating_add(head.len() + continue_block.len()) > MAX_RESPONSE {
            return Err(ReadError::TooLarge);
        }
        reader.ensure(cl, timeout, on_chunk).await?;
        reader.buf.drain(..cl).collect()
    } else {
        log(
            "Response has no content-length - doing a one-second socket read instead. This is slow!",
        );
        reader
            .read_until_idle(Duration::from_secs(1), on_chunk)
            .await?;
        close_after = true;
        std::mem::take(&mut reader.buf)
    };
    let body_end_at = Instant::now();

    let (body, truncated, decoded) = decode_body_checked(&head, body, MAX_RESPONSE);
    continue_block.extend_from_slice(&head);
    Ok(RawResponse {
        head: continue_block,
        body,
        truncated,
        decoded,
        close_after,
        header_end_at,
        body_end_at,
    })
}

/// The error for a length that is not plain digits. It quotes the value, as the response that
/// holds it is not shown; a long one is no length at all, and its start may be half a secret.
fn bad_length(what: &str, text: &[u8]) -> ReadError {
    ReadError::Protocol(if text.len() > 32 {
        format!(
            "can't parse {what}: {} bytes that are no number",
            text.len()
        )
    } else {
        format!("can't parse {what} \"{}\"", text.escape_ascii())
    })
}

async fn read_chunked(
    reader: &mut ResponseReader,
    head_len: usize,
    timeout: Duration,
    on_chunk: &mut (dyn FnMut(&[u8]) + Send),
) -> Result<Vec<u8>, ReadError> {
    if head_len > MAX_RESPONSE {
        return Err(ReadError::TooLarge);
    }
    let mut wire_bytes = head_len;
    let mut body = Vec::new();
    loop {
        let remaining = MAX_RESPONSE.saturating_sub(wire_bytes);
        let end = reader.line_end(0, remaining, timeout, on_chunk).await?;
        wire_bytes = wire_bytes.saturating_add(end);
        let line = &reader.buf[..end];
        let size_text = line
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        let size = number(size_text, /* hex= */ true)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| bad_length("chunk size", size_text))?;
        reader.buf.drain(..end);
        if size == 0 {
            break;
        }
        if size.saturating_add(wire_bytes) > MAX_RESPONSE {
            return Err(ReadError::TooLarge);
        }
        reader.ensure(size, timeout, on_chunk).await?;
        wire_bytes = wire_bytes.saturating_add(size);
        body.extend_from_slice(&reader.buf[..size]);
        reader.buf.drain(..size);
        let remaining = MAX_RESPONSE.saturating_sub(wire_bytes);
        let crlf_end = reader.line_end(0, remaining, timeout, on_chunk).await?;
        wire_bytes = wire_bytes.saturating_add(crlf_end);
        if !reader.buf[..crlf_end].trim_ascii().is_empty() {
            return Err(ReadError::Protocol(
                "expected CRLF after chunk data".to_owned(),
            ));
        }
        reader.buf.drain(..crlf_end);
    }
    // Trailers, up to the blank line.
    loop {
        let remaining = MAX_RESPONSE.saturating_sub(wire_bytes);
        let end = reader.line_end(0, remaining, timeout, on_chunk).await?;
        wire_bytes = wire_bytes.saturating_add(end);
        let blank = reader.buf[..end].trim_ascii().is_empty();
        reader.buf.drain(..end);
        if blank {
            break;
        }
    }
    Ok(body)
}

/// Token 1 of the start line as a status code; 0 when it doesn't parse.
pub fn status_code(msg: &[u8]) -> i64 {
    let line_end = msg.iter().position(|&b| b == b'\n').unwrap_or(msg.len());
    let line = msg[..line_end]
        .strip_suffix(b"\r")
        .unwrap_or(&msg[..line_end]);
    let Some(sp1) = line.iter().position(|&b| b == b' ') else {
        return 0;
    };
    let rest = &line[sp1 + 1..];
    let code_bytes = rest.split(|&b| b == b' ').next().unwrap_or_default();
    std::str::from_utf8(code_bytes)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn wants_close(head: &[u8]) -> bool {
    let conns = headers_all(head, "connection");
    let has = |token: &[u8]| {
        conns.iter().any(|v| {
            v.split(|&b| b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(token))
        })
    };
    has(b"close") || (head.starts_with(b"HTTP/1.0") && !has(b"keep-alive"))
}

/// Undoes the `Content-Encoding` codings (gzip, deflate, br, zstd; stacked ones outermost-first)
/// of `body`, keeping it as is on any error or for a 206 slice not starting at byte 0.
pub fn decode_body(head: &[u8], body: Vec<u8>) -> Vec<u8> {
    decode_body_capped(head, body, MAX_RESPONSE).0
}

/// Like [`decode_body`], capping the decoded output at `cap` bytes and reporting truncation.
pub fn decode_body_capped(head: &[u8], body: Vec<u8>, cap: usize) -> (Vec<u8>, bool) {
    let (body, truncated, _) = decode_body_checked(head, body, cap);
    (body, truncated)
}

/// Like [`decode_body_capped`], also saying whether a coding was removed (`false`: `body` is
/// returned as received, still encoded when the header names a coding).
pub fn decode_body_checked(head: &[u8], body: Vec<u8>, cap: usize) -> (Vec<u8>, bool, bool) {
    let Ok(layers) = codings(headers_all(head, "content-encoding")) else {
        return (body, false, false);
    };
    let status = u16::try_from(status_code(head)).unwrap_or(0);
    if layers.is_empty() || mid_range(status, headers_all(head, "content-range")) {
        return (body, false, false);
    }
    // Content-Encoding lists codings in application order: undo outermost (last) first.
    let mut out: Option<Vec<u8>> = None;
    let mut truncated = false;
    for &layer in layers.as_slice().iter().rev() {
        let input = out.as_deref().unwrap_or(&body);
        let Some((decoded, cut)) = decode_layer(layer, input, cap) else {
            return (body, false, false);
        };
        truncated |= cut;
        out = Some(decoded);
    }
    match out {
        Some(out) => (out, truncated, true),
        None => (body, false, false),
    }
}

/// Undoes one coding of `input`, at most `cap` decoded bytes; `None` when nothing decodes.
fn decode_layer(layer: Coding, input: &[u8], cap: usize) -> Option<(Vec<u8>, bool)> {
    match layer {
        Coding::Gzip => read_capped(flate2::read::MultiGzDecoder::new(input), cap),
        Coding::Deflate => read_capped(flate2::read::ZlibDecoder::new(input), cap)
            .or_else(|| read_capped(flate2::read::DeflateDecoder::new(input), cap)),
        Coding::Br => read_capped(brotli_decompressor::Decompressor::new(input, 4096), cap),
        Coding::Zstd => zstd::stream::read::Decoder::with_buffer(input)
            .ok()
            .and_then(|mut d| {
                // RFC 9659: HTTP zstd windows are at most 8 MiB; a larger one is refused
                // rather than allocated.
                d.window_log_max(23).ok()?;
                read_capped(d, cap)
            }),
    }
}

fn read_capped(mut reader: impl Read, cap: usize) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while out.len() <= cap {
        let want = buf.len().min(cap + 1 - out.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // A body cut short (a capped raw read) still yields the prefix it decoded.
            Err(_) if !out.is_empty() => return Some((out, true)),
            Err(_) => return None,
        }
    }
    let truncated = out.len() > cap;
    if truncated {
        out.truncate(cap);
    }
    Some((out, truncated))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::io::Write;

    use tokio::io::AsyncWriteExt;

    use super::*;

    const T: Duration = Duration::from_secs(5);

    async fn reader_for(data: Vec<u8>, close: bool) -> ResponseReader {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            server.write_all(&data).await.unwrap();
            if !close {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        ResponseReader::new(Box::new(client), 1024)
    }

    async fn read(r: &mut ResponseReader, head: bool) -> Result<RawResponse, ReadError> {
        read_response(r, head, false, T, &mut |_| {}, &|_| {}).await
    }

    #[tokio::test]
    async fn pipelined_content_length() {
        let one = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc".to_vec();
        let mut data = one.repeat(2);
        data.extend_from_slice(b"HTTP/1.1");
        let mut r = reader_for(data, false).await;
        for _ in 0..2 {
            let resp = read(&mut r, false).await.unwrap();
            assert_eq!(resp.body, b"abc");
            assert!(!resp.close_after);
        }
        assert_eq!(r.buf, b"HTTP/1.1");
    }

    #[tokio::test]
    async fn chunked_with_extensions_and_trailers() {
        let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\nNEXT".to_vec();
        let mut r = reader_for(data, false).await;
        let resp = read(&mut r, false).await.unwrap();
        assert_eq!(resp.body, b"abcde");
        assert_eq!(r.buf, b"NEXT");
    }

    /// A cut value reads like the whole one, and nobody who looks for the whole one finds it.
    #[tokio::test]
    async fn a_bad_length_is_quoted_whole_or_not_at_all() {
        for (size, want) in [
            ("+2", "can't parse chunk size \"+2\""),
            (
                r#"{"token":"sk_live_show_secret_0123456789"}"#,
                "can't parse chunk size: 42 bytes that are no number",
            ),
        ] {
            let data = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\n");
            let mut r = reader_for(data.into_bytes(), false).await;
            let err = read(&mut r, false).await.expect_err("no chunk size");
            assert_matches!(err, ReadError::Protocol(m) if m == want);
        }
    }

    #[tokio::test]
    async fn gzip_body_decoded_head_kept() {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"hello world").unwrap();
        let gz = enc.finish().unwrap();
        let mut data = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        data.extend_from_slice(&gz);
        let mut r = reader_for(data, false).await;
        let resp = read(&mut r, false).await.unwrap();
        assert_eq!(resp.body, b"hello world");
        assert!(resp.decoded);
        assert!(!resp.truncated);
        assert!(find(&resp.head, b"Content-Encoding: gzip").is_some());
    }

    #[tokio::test]
    async fn skips_continue() {
        let data =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx".to_vec();
        let mut r = reader_for(data, false).await;
        let resp = read(&mut r, false).await.unwrap();
        assert!(resp.head.starts_with(b"HTTP/1.1 100 Continue\r\n\r\n"));
        let mut whole = resp.head.clone();
        whole.extend_from_slice(&resp.body);
        assert_eq!(status_code(&whole[skip_interim(&whole)..]), 200);
        let (start, headers, body_at) = split_message(&whole).expect("final head");
        assert_eq!(start, b"HTTP/1.1 200 OK");
        assert_eq!(headers, [(&b"Content-Length"[..], &b"1"[..])]);
        assert_eq!(&whole[body_at..], b"x");
        assert_eq!(resp.body, b"x");
    }

    #[tokio::test]
    async fn head_has_no_body() {
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec();
        let mut r = reader_for(data, false).await;
        let resp = read(&mut r, true).await.unwrap();
        assert!(resp.body.is_empty());
    }

    #[tokio::test]
    async fn unframed_reads_to_eof() {
        let data = b"HTTP/1.1 200 OK\r\n\r\nall of it".to_vec();
        let mut r = reader_for(data, true).await;
        let resp = read(&mut r, false).await.unwrap();
        assert_eq!(resp.body, b"all of it");
        assert!(resp.close_after);
    }

    #[tokio::test]
    async fn too_large() {
        let data = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            11 * 1024 * 1024
        )
        .into_bytes();
        let mut r = reader_for(data, false).await;
        assert_matches!(read(&mut r, false).await, Err(ReadError::TooLarge));
    }

    #[tokio::test]
    async fn empty_read_is_eof() {
        let mut r = reader_for(Vec::new(), true).await;
        let err = read(&mut r, false).await.unwrap_err();
        assert_matches!(err, ReadError::Eof);
        assert_eq!(err.to_string(), "No response");
    }

    #[test]
    fn http10_closes() {
        assert!(wants_close(b"HTTP/1.0 200 OK\r\n\r\n"));
        assert!(!wants_close(
            b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\n"
        ));
        assert!(wants_close(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"));
    }

    #[tokio::test]
    async fn line_end_enforces_max_len_with_pipelined_and_unterminated() {
        // Exact limit fits even when pipelined next-response bytes follow '\n'.
        let mut r = reader_for(b"abc\nNEXT_PIPELINED_BYTES".to_vec(), false).await;
        assert_eq!(r.line_end(0, 4, T, &mut |_| {}).await.unwrap(), 4);

        // One byte over max_len fails with TooLarge.
        let mut r = reader_for(b"abc\n".to_vec(), false).await;
        assert_matches!(
            r.line_end(0, 3, T, &mut |_| {}).await,
            Err(ReadError::TooLarge)
        );

        // Unterminated line exceeding max_len fails without waiting for '\n'.
        let mut r = reader_for(b"abcdef".to_vec(), false).await;
        assert_matches!(
            r.line_end(0, 3, T, &mut |_| {}).await,
            Err(ReadError::TooLarge)
        );
    }

    #[tokio::test]
    async fn chunked_rejects_unbounded_trailers() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
            if server.write_all(head).await.is_err() {
                return;
            }
            let trailer = format!("X-Trailer: {}\r\n", "a".repeat(1000)).into_bytes();
            let batch = trailer.repeat(16);
            while server.write_all(&batch).await.is_ok() {}
        });
        let mut r = ResponseReader::new(Box::new(client), 16 * 1024);
        assert_matches!(read(&mut r, false).await, Err(ReadError::TooLarge));
    }

    #[tokio::test]
    async fn chunked_rejects_unbounded_extensions() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if server.write_all(head).await.is_err() {
                return;
            }
            let chunk = format!("1;ext={}\r\nx\r\n", "a".repeat(1000)).into_bytes();
            let batch = chunk.repeat(16);
            while server.write_all(&batch).await.is_ok() {}
        });
        let mut r = ResponseReader::new(Box::new(client), 16 * 1024);
        assert_matches!(read(&mut r, false).await, Err(ReadError::TooLarge));
    }

    #[tokio::test]
    async fn chunked_rejects_unterminated_extension_line() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;";
            if server.write_all(head).await.is_err() {
                return;
            }
            let fill = vec![b'a'; 16 * 1024];
            while server.write_all(&fill).await.is_ok() {}
        });
        let mut r = ResponseReader::new(Box::new(client), 16 * 1024);
        assert_matches!(read(&mut r, false).await, Err(ReadError::TooLarge));
    }

    #[tokio::test]
    async fn truncated_gzip_sets_raw_response_truncated() {
        let text: Vec<u8> = (0..)
            .flat_map(|i: u32| format!("line {i} of a long text body {}\n", i * 7919).into_bytes())
            .take(256 << 10)
            .collect();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&text).unwrap();
        let mut gz = enc.finish().unwrap();
        gz.truncate(4096);
        let mut data = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        data.extend_from_slice(&gz);
        let mut r = reader_for(data, false).await;
        let resp = read(&mut r, false).await.unwrap();
        assert!(resp.decoded);
        assert!(resp.truncated);
        assert!(!resp.body.is_empty());
        assert!(text.starts_with(&resp.body));
    }

    #[test]
    fn decode_undoes_identity_and_stacked_and_skips_mid_ranges() {
        let gzip = |data: &[u8]| {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let gz = gzip(b"payload");
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: identity, gzip\r\n\r\n";
        assert_eq!(
            decode_body_checked(head, gz.clone(), 1 << 20),
            (b"payload".to_vec(), false, true)
        );

        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(&gz).unwrap();
        let stacked = zlib.finish().unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, deflate\r\n\r\n";
        assert_eq!(
            decode_body_checked(head, stacked, 1 << 20),
            (b"payload".to_vec(), false, true)
        );

        let head = b"HTTP/1.1 206 Partial Content\r\nContent-Encoding: gzip\r\nContent-Range: bytes 5-9/10\r\n\r\n";
        assert_eq!(
            decode_body_checked(head, gz.clone(), 1 << 20),
            (gz.clone(), false, false)
        );
        // On a 200 the header means nothing: the body is decoded.
        let head =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Range: bytes 5-9/10\r\n\r\n";
        assert_eq!(
            decode_body_checked(head, gz, 1 << 20),
            (b"payload".to_vec(), false, true)
        );
    }

    #[tokio::test]
    async fn lf_only_split_skip_interim_and_headers_all() {
        let msg = b"GET / HTTP/1.1\nHost: t\nX-A: 1\n\nbody";
        let (start, headers, body_at) = split_message(msg).expect("lf-only message");
        assert_eq!(start, b"GET / HTTP/1.1");
        assert_eq!(
            headers,
            [(&b"Host"[..], &b"t"[..]), (&b"X-A"[..], &b"1"[..])]
        );
        assert_eq!(&msg[body_at..], b"body");

        // Earliest of \r\n\r\n and \n\n ends the head even if the body contains the other.
        let mixed = b"POST / HTTP/1.1\nHost: t\n\nfoo\r\n\r\nbar";
        let (_, _, body_at) = split_message(mixed).expect("earliest lf-only head");
        assert_eq!(&mixed[body_at..], b"foo\r\n\r\nbar");

        // LF-only interim 1xx head is skipped.
        let interim = b"HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nX-A: 1\n\nok";
        let off = skip_interim(interim);
        assert_eq!(&interim[off..off + 15], b"HTTP/1.1 200 OK");
        let (start, headers, body_at) = split_message(interim).expect("lf-only after interim");
        assert_eq!(start, b"HTTP/1.1 200 OK");
        assert_eq!(headers, [(&b"X-A"[..], &b"1"[..])]);
        assert_eq!(&interim[body_at..], b"ok");

        // headers_all stops at \n\n and does not read fake headers from the body.
        let with_body = b"HTTP/1.1 200 OK\nX-A: 1\n\nX-A: from-body";
        assert_eq!(headers_all(with_body, "x-a"), vec![&b"1"[..]]);

        // Wire read_response still requires \r\n\r\n.
        let mut r = reader_for(b"HTTP/1.1 200 OK\nContent-Length: 2\n\nok".to_vec(), true).await;
        assert_matches!(read(&mut r, false).await, Err(ReadError::Io(_)));
    }
}

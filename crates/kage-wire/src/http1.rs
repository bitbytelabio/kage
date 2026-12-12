//! Reading HTTP/1.x responses off a (possibly pipelined) connection, and message helpers.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::bytes::find;

/// Largest response (head plus body) an engine accepts.
pub const MAX_RESPONSE: usize = 10 * 1024 * 1024;

/// Splits a raw HTTP/1 message into its start line, its headers (name, trimmed value) and the
/// offset of its body. A response's interim `1xx` heads (except `101`) are skipped. `None` when
/// the message has no blank line ending its head.
#[allow(clippy::type_complexity)]
pub fn split_message(msg: &[u8]) -> Option<(&[u8], Vec<(&[u8], &[u8])>, usize)> {
    let head_start = skip_interim(msg);
    let head_end = head_start + find(&msg[head_start..], b"\r\n\r\n")?;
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
    Some((start, headers, head_end + 4))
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
        match find(&msg[at..], b"\r\n\r\n") {
            Some(end) => at += end + 4,
            None => break,
        }
    }
    at
}

/// All values of header `name` (case-insensitive) in `head`, which may lack its blank line.
pub fn headers_all<'a>(head: &'a [u8], name: &str) -> Vec<&'a [u8]> {
    let head_end = find(head, b"\r\n\r\n").unwrap_or(head.len());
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
    async fn line_end(
        &mut self,
        from: usize,
        timeout: Duration,
        on_chunk: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<usize, ReadError> {
        loop {
            if let Some(i) = self.buf[from.min(self.buf.len())..]
                .iter()
                .position(|&b| b == b'\n')
            {
                return Ok(from + i + 1);
            }
            if self.buf.len() > MAX_RESPONSE {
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
                let n: usize = std::str::from_utf8(part.trim_ascii())
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| ReadError::Protocol("can't parse content length".to_owned()))?;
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

    let (body, _, decoded) = decode_body_checked(&head, body, MAX_RESPONSE);
    continue_block.extend_from_slice(&head);
    Ok(RawResponse {
        head: continue_block,
        body,
        decoded,
        close_after,
        header_end_at,
        body_end_at,
    })
}

async fn read_chunked(
    reader: &mut ResponseReader,
    head_len: usize,
    timeout: Duration,
    on_chunk: &mut (dyn FnMut(&[u8]) + Send),
) -> Result<Vec<u8>, ReadError> {
    let mut body = Vec::new();
    loop {
        let end = reader.line_end(0, timeout, on_chunk).await?;
        let line = &reader.buf[..end];
        let size_text = line
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        let size = std::str::from_utf8(size_text)
            .ok()
            .and_then(|s| usize::from_str_radix(s, 16).ok())
            .ok_or_else(|| ReadError::Protocol("can't parse chunk size".to_owned()))?;
        reader.buf.drain(..end);
        if size == 0 {
            break;
        }
        if size.saturating_add(head_len + body.len()) > MAX_RESPONSE {
            return Err(ReadError::TooLarge);
        }
        reader.ensure(size, timeout, on_chunk).await?;
        body.extend_from_slice(&reader.buf[..size]);
        reader.buf.drain(..size);
        let crlf_end = reader.line_end(0, timeout, on_chunk).await?;
        if !reader.buf[..crlf_end].trim_ascii().is_empty() {
            return Err(ReadError::Protocol(
                "expected CRLF after chunk data".to_owned(),
            ));
        }
        reader.buf.drain(..crlf_end);
    }
    // Trailers, up to the blank line.
    loop {
        let end = reader.line_end(0, timeout, on_chunk).await?;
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

/// Removes a single gzip, deflate or br `Content-Encoding` from `body`, keeping it as is on any error.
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
    let mut single_enc: Option<Vec<u8>> = None;
    for raw in headers_all(head, "content-encoding") {
        for tok in raw.split(|&b| b == b',') {
            let tok = tok.trim_ascii();
            if tok.is_empty() {
                continue;
            }
            if single_enc.is_some() {
                // Stacked Content-Encoding: leave untouched.
                return (body, false, false);
            }
            single_enc = Some(tok.to_ascii_lowercase());
        }
    }
    let Some(enc) = single_enc else {
        return (body, false, false);
    };
    let decoded = match enc.as_slice() {
        b"gzip" | b"x-gzip" => read_capped(flate2::read::MultiGzDecoder::new(body.as_slice()), cap),
        b"deflate" => read_capped(flate2::read::ZlibDecoder::new(body.as_slice()), cap)
            .or_else(|| read_capped(flate2::read::DeflateDecoder::new(body.as_slice()), cap)),
        b"br" => read_capped(
            brotli_decompressor::Decompressor::new(body.as_slice(), 4096),
            cap,
        ),
        b"zstd" => zstd::stream::read::Decoder::with_buffer(body.as_slice())
            .ok()
            .and_then(|mut d| {
                // RFC 9659: HTTP zstd windows are at most 8 MiB; a larger one is refused
                // rather than allocated.
                d.window_log_max(23).ok()?;
                read_capped(d, cap)
            }),
        _ => None,
    };
    match decoded {
        Some((out, truncated)) => (out, truncated, true),
        None => (body, false, false),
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
}

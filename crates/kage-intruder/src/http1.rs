//! Reading HTTP/1.x responses off a (possibly pipelined) connection, and message helpers.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::bytes::find;
use crate::log::Log;

/// Largest response (head plus body) an engine accepts.
pub(crate) const MAX_RESPONSE: usize = 10 * 1024 * 1024;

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
pub(crate) fn skip_interim(msg: &[u8]) -> usize {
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

/// The first value of header `name` (case-insensitive) in `head`, which may lack its blank line.
pub(crate) fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let head_end = find(head, b"\r\n\r\n").unwrap_or(head.len());
    head[..head_end]
        .split(|&b| b == b'\n')
        .skip(1)
        .find_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|&b| b == b':')?;
            line[..colon]
                .trim_ascii()
                .eq_ignore_ascii_case(name.as_bytes())
                .then(|| line[colon + 1..].trim_ascii())
        })
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ReadError {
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
pub(crate) struct RawResponse {
    /// Status line and headers including the blank line, after any interim `1xx` heads.
    pub(crate) head: Vec<u8>,
    /// The body with transfer and content encodings removed.
    pub(crate) body: Vec<u8>,
    pub(crate) close_after: bool,
    pub(crate) header_end_at: Instant,
    pub(crate) body_end_at: Instant,
}

/// The read half of a connection plus the bytes read past the last response.
pub(crate) struct ResponseReader {
    inner: Box<dyn AsyncRead + Send + Unpin>,
    buf: Vec<u8>,
    /// Read buffer of `read_size` bytes, reused for every read.
    chunk: Box<[u8]>,
    /// Bytes at the end of `buf` read by [`ResponseReader::fill_more`] and not yet reported.
    unreported: usize,
}

impl ResponseReader {
    pub(crate) fn new(inner: Box<dyn AsyncRead + Send + Unpin>, read_size: usize) -> Self {
        ResponseReader {
            inner,
            buf: Vec::new(),
            chunk: vec![0u8; read_size.max(1)].into_boxed_slice(),
            unreported: 0,
        }
    }

    /// Reads one chunk into the buffer without reporting it; 0 on EOF. Cancel-safe.
    pub(crate) async fn fill_more(&mut self) -> io::Result<usize> {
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
pub(crate) async fn read_response(
    reader: &mut ResponseReader,
    head_request: bool,
    ignore_length: bool,
    timeout: Duration,
    on_chunk: &mut (dyn FnMut(&[u8]) + Send),
    log: &Log,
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

    let mut close_after = wants_close(&head);
    let has_body =
        !(head_request || status == 204 || status == 304 || (100..200).contains(&status));
    let body = if !has_body {
        Vec::new()
    } else if ignore_length {
        let eof = reader
            .read_until_idle(Duration::from_secs(5), on_chunk)
            .await?;
        close_after |= eof;
        std::mem::take(&mut reader.buf)
    } else if header(&head, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().windows(7).any(|w| w == b"chunked"))
    {
        read_chunked(reader, head.len() + continue_block.len(), timeout, on_chunk).await?
    } else if let Some(cl) = header(&head, "content-length") {
        let cl: usize = std::str::from_utf8(cl)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| ReadError::Protocol("can't parse content length".to_owned()))?;
        if cl.saturating_add(head.len() + continue_block.len()) > MAX_RESPONSE {
            return Err(ReadError::TooLarge);
        }
        reader.ensure(cl, timeout, on_chunk).await?;
        reader.buf.drain(..cl).collect()
    } else {
        log.line(
            "Response has no content-length - doing a one-second socket read instead. This is slow!",
        );
        reader
            .read_until_idle(Duration::from_secs(1), on_chunk)
            .await?;
        close_after = true;
        std::mem::take(&mut reader.buf)
    };
    let body_end_at = Instant::now();

    let body = decode_body(&head, body);
    continue_block.extend_from_slice(&head);
    Ok(RawResponse {
        head: continue_block,
        body,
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
    let mut pos = 0;
    loop {
        let end = reader.line_end(pos, timeout, on_chunk).await?;
        let line = &reader.buf[pos..end];
        let size_text = line
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        let size = std::str::from_utf8(size_text)
            .ok()
            .and_then(|s| usize::from_str_radix(s, 16).ok())
            .ok_or_else(|| ReadError::Protocol("can't parse chunk size".to_owned()))?;
        pos = end;
        if size == 0 {
            break;
        }
        if size.saturating_add(head_len + body.len()) > MAX_RESPONSE {
            return Err(ReadError::TooLarge);
        }
        reader.ensure(pos + size, timeout, on_chunk).await?;
        body.extend_from_slice(&reader.buf[pos..pos + size]);
        pos += size;
        pos = reader.line_end(pos, timeout, on_chunk).await?;
    }
    // Trailers, up to the blank line.
    loop {
        let end = reader.line_end(pos, timeout, on_chunk).await?;
        let blank = reader.buf[pos..end].trim_ascii().is_empty();
        pos = end;
        if blank {
            break;
        }
    }
    reader.buf.drain(..pos);
    Ok(body)
}

/// Token 1 of the start line as a status code; 0 when it doesn't parse.
pub(crate) fn status_code(msg: &[u8]) -> i64 {
    let line_end = msg.iter().position(|&b| b == b'\n').unwrap_or(msg.len());
    std::str::from_utf8(&msg[..line_end])
        .ok()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn wants_close(head: &[u8]) -> bool {
    let conn = header(head, "connection").map(<[u8]>::to_ascii_lowercase);
    let has = |token: &[u8]| {
        conn.as_ref()
            .is_some_and(|v| v.split(|&b| b == b',').any(|t| t.trim_ascii() == token))
    };
    has(b"close") || (head.starts_with(b"HTTP/1.0") && !has(b"keep-alive"))
}

/// Removes a gzip, deflate or br `Content-Encoding` from `body`, keeping it as is on any error.
pub(crate) fn decode_body(head: &[u8], body: Vec<u8>) -> Vec<u8> {
    let Some(enc) = header(head, "content-encoding") else {
        return body;
    };
    let enc = enc.trim_ascii().to_ascii_lowercase();
    let decoded = match enc.as_slice() {
        b"gzip" | b"x-gzip" => read_capped(flate2::read::MultiGzDecoder::new(body.as_slice())),
        b"deflate" => read_capped(flate2::read::ZlibDecoder::new(body.as_slice()))
            .or_else(|| read_capped(flate2::read::DeflateDecoder::new(body.as_slice()))),
        b"br" => read_capped(brotli_decompressor::Decompressor::new(
            body.as_slice(),
            4096,
        )),
        _ => None,
    };
    decoded.unwrap_or(body)
}

fn read_capped(reader: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .take(MAX_RESPONSE as u64)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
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
        read_response(r, head, false, T, &mut |_| {}, &Log::default()).await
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
        let rec = crate::record::ReqRecord {
            response: Some(whole.clone()),
            ..Default::default()
        };
        assert_eq!(rec.status(), 200);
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

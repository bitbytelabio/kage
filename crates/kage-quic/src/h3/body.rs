//! Streaming HTTP/3 message bodies.

use std::any::Any;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use http_body::Frame;
use tokio::sync::mpsc;

use super::error::H3Error;
use super::frame::{self, StreamReader};
use crate::qpack::Decoder;

/// A received HTTP/3 body: DATA frames, then trailers.
pub struct RecvBody {
    rx: Option<mpsc::Receiver<Result<Frame<Bytes>, H3Error>>>,
}

impl std::fmt::Debug for RecvBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecvBody").finish_non_exhaustive()
    }
}

impl RecvBody {
    /// A body that ends immediately.
    pub fn empty() -> Self {
        Self { rx: None }
    }

    /// Reads the rest of a request/response stream in a task. `keep` stays alive until the
    /// stream ends (the client connection handle, so it is not closed mid-body).
    pub(crate) fn spawn(
        conn: quinn::Connection,
        mut reader: StreamReader,
        decoder: Arc<Decoder>,
        stream_id: u64,
        keep: Option<Arc<dyn Any + Send + Sync>>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let _keep = keep;
            tokio::select! {
                biased;
                () = tx.closed() => {
                    let _ = reader.recv.stop(frame::code(frame::H3_REQUEST_CANCELLED));
                    decoder.cancel_stream(stream_id);
                }
                res = pump(&mut reader, &decoder, stream_id, &tx) => {
                    if let Err(e) = res {
                        if let Some((code, reason)) = e.connection_error() {
                            conn.close(frame::code(code), reason.as_bytes());
                        } else if matches!(e, H3Error::FieldSectionTooLarge) {
                            let _ = reader.recv.stop(frame::code(frame::H3_REQUEST_CANCELLED));
                        } else if let H3Error::Protocol { code, .. } = e {
                            let _ = reader.recv.stop(frame::code(code));
                            decoder.cancel_stream(stream_id);
                        } else if matches!(e, H3Error::StreamReset(_)) {
                            decoder.cancel_stream(stream_id);
                        }
                        let _ = tx.send(Err(e)).await;
                    }
                }
            }
        });
        Self { rx: Some(rx) }
    }
}

async fn pump(
    reader: &mut StreamReader,
    decoder: &Decoder,
    stream_id: u64,
    tx: &mpsc::Sender<Result<Frame<Bytes>, H3Error>>,
) -> Result<(), H3Error> {
    while let Some((ty, len)) = reader.frame_header().await? {
        match ty {
            frame::DATA => {
                let mut left = len;
                while left > 0 {
                    let chunk = reader.chunk(left).await?;
                    left -= chunk.len() as u64;
                    if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                        let _ = reader.recv.stop(frame::code(frame::H3_REQUEST_CANCELLED));
                        decoder.cancel_stream(stream_id);
                        return Ok(());
                    }
                }
            }
            frame::HEADERS => {
                let block = reader.bytes(len).await?;
                let section = decoder.decode(stream_id, &block).await?;
                let trailers = fields_to_headers(&section.fields)?;
                let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                // RFC 9114 §4.1: reject any forbidden frame already buffered after trailers
                // without blocking on QUIC FIN (some H3 clients, e.g. `h3::client`'s
                // `send_trailers`, wait for the response before finishing the send stream).
                while let Some((next_ty, next_len)) = reader.try_buffered_frame_header() {
                    if matches!(
                        next_ty,
                        frame::DATA
                            | frame::HEADERS
                            | frame::PUSH_PROMISE
                            | frame::SETTINGS
                            | frame::GOAWAY
                            | frame::MAX_PUSH_ID
                            | frame::CANCEL_PUSH
                    ) {
                        return Err(H3Error::protocol(
                            frame::H3_FRAME_UNEXPECTED,
                            format!("frame 0x{next_ty:x} after trailers"),
                        ));
                    }
                    if !reader.try_skip_buffered(next_len) {
                        break;
                    }
                }
                return Ok(());
            }
            frame::PUSH_PROMISE
            | frame::SETTINGS
            | frame::GOAWAY
            | frame::MAX_PUSH_ID
            | frame::CANCEL_PUSH => {
                return Err(H3Error::protocol(
                    frame::H3_FRAME_UNEXPECTED,
                    format!("frame 0x{ty:x} on a request stream"),
                ));
            }
            _ => reader.skip(len).await?,
        }
    }
    Ok(())
}

/// Regular fields into a header map; pseudo-headers are rejected.
pub(crate) fn fields_to_headers(fields: &[(Vec<u8>, Vec<u8>)]) -> Result<HeaderMap, H3Error> {
    let mut map = HeaderMap::with_capacity(fields.len());
    for (n, v) in fields {
        if n.first() == Some(&b':') {
            return Err(H3Error::protocol(
                frame::H3_MESSAGE_ERROR,
                "pseudo-header in trailers",
            ));
        }
        if n.iter().any(u8::is_ascii_uppercase) {
            return Err(H3Error::protocol(
                frame::H3_MESSAGE_ERROR,
                "uppercase header name in trailers",
            ));
        }
        let name = HeaderName::from_bytes(n)
            .map_err(|_| H3Error::protocol(frame::H3_MESSAGE_ERROR, "invalid field name"))?;
        let value = HeaderValue::from_bytes(v)
            .map_err(|_| H3Error::protocol(frame::H3_MESSAGE_ERROR, "invalid field value"))?;
        map.append(name, value);
    }
    Ok(map)
}

impl http_body::Body for RecvBody {
    type Data = Bytes;
    type Error = H3Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, H3Error>>> {
        let Some(rx) = self.rx.as_mut() else {
            return Poll::Ready(None);
        };
        match rx.poll_recv(cx) {
            Poll::Ready(None) => {
                self.rx = None;
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.rx.is_none()
    }
}

/// Connection-specific fields that HTTP/3 forbids (RFC 9114 §4.2).
pub(crate) fn is_connection_specific(name: &str, value: &[u8]) -> bool {
    match name {
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => true,
        "te" => !value.eq_ignore_ascii_case(b"trailers"),
        _ => false,
    }
}

/// Writes a body (DATA frames, then trailers as HEADERS) to `send`.
pub(crate) async fn send_body<B>(
    send: &mut quinn::SendStream,
    body: B,
    huffman: bool,
) -> Result<(), H3Error>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: std::fmt::Display,
{
    use http_body_util::BodyExt as _;
    let mut body = std::pin::pin!(body);
    while let Some(f) = body.frame().await {
        let f = f.map_err(|e| H3Error::Body(e.to_string()))?;
        match f.into_data() {
            Ok(data) => {
                if !data.is_empty() {
                    send.write_all(&frame::header(frame::DATA, data.len()))
                        .await?;
                    send.write_chunk(data).await?;
                }
            }
            Err(f) => {
                if let Ok(trailers) = f.into_trailers() {
                    let fields: Vec<(Vec<u8>, Vec<u8>)> = trailers
                        .iter()
                        .filter(|(n, v)| !is_connection_specific(n.as_str(), v.as_bytes()))
                        .map(|(n, v)| (n.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()))
                        .collect();
                    let block = crate::qpack::encode_fields(&fields, huffman);
                    send.write_all(&frame::frame(frame::HEADERS, &block))
                        .await?;
                }
            }
        }
    }
    Ok(())
}

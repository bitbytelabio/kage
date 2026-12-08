//! HTTP body type plus body buffering and streaming helpers.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Body as HyperBody, Frame, Incoming, SizeHint};

use crate::addon::BodyStream;
use crate::detect::map_hyper_error;
use crate::error::ProxyError;

pub(crate) type HttpBody = UnsyncBoxBody<Bytes, ProxyError>;

/// A received body: from hyper (client requests, hyper upstream responses), from the
/// fingerprint-faithful `http2` upstream client, or from HTTP/3 (either side).
pub(crate) enum RecvBody {
    Hyper(Incoming),
    #[cfg(feature = "browser-fingerprint")]
    H2(http2::RecvStream),
    H3(kage_quic::h3::RecvBody),
}

impl HyperBody for RecvBody {
    type Data = Bytes;
    type Error = ProxyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyError>>> {
        match self.get_mut() {
            Self::Hyper(body) => Pin::new(body)
                .poll_frame(cx)
                .map_err(|e| map_hyper_error(&e, false)),
            #[cfg(feature = "browser-fingerprint")]
            Self::H2(stream) => crate::fingerprint::h2client::poll_frame(stream, cx),
            Self::H3(body) => Pin::new(body)
                .poll_frame(cx)
                .map_err(|e| ProxyError::Other(e.to_string())),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Hyper(body) => body.is_end_stream(),
            #[cfg(feature = "browser-fingerprint")]
            Self::H2(stream) => stream.is_end_stream(),
            Self::H3(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Hyper(body) => body.size_hint(),
            #[cfg(feature = "browser-fingerprint")]
            Self::H2(_) => SizeHint::default(),
            Self::H3(_) => SizeHint::default(),
        }
    }
}

pub(crate) fn empty_body() -> HttpBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub(crate) fn full_body(bytes: impl Into<Bytes>) -> HttpBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub(super) enum BufferedOrStream {
    Buffered(Vec<u8>),
    Streamed(BodyStream),
}

pub(super) async fn buffer_body_up_to_limit(
    mut incoming: RecvBody,
    limit: usize,
) -> Result<BufferedOrStream, ProxyError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res?;
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            buf.extend_from_slice(&data);
            if buf.len() >= limit {
                let rest = incoming_to_stream(incoming);
                return Ok(BufferedOrStream::Streamed(prepend_stream(buf, rest)));
            }
        }
    }
    Ok(BufferedOrStream::Buffered(buf))
}

pub(super) fn incoming_to_stream(incoming: RecvBody) -> BodyStream {
    Box::pin(IncomingStream { inner: incoming })
}

struct IncomingStream {
    inner: RecvBody,
}

impl Stream for IncomingStream {
    type Item = Result<Bytes, ProxyError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Poll::Ready(Some(Ok(data)));
                    }
                }
            }
        }
    }
}

pub(super) fn single_chunk_stream(bytes: Vec<u8>) -> BodyStream {
    if bytes.is_empty() {
        Box::pin(futures_util::stream::empty())
    } else {
        Box::pin(futures_util::stream::once(
            async move { Ok(Bytes::from(bytes)) },
        ))
    }
}

pub(super) fn prepend_stream(prefix: Vec<u8>, tail: BodyStream) -> BodyStream {
    let head = futures_util::stream::once(async move { Ok(Bytes::from(prefix)) });
    Box::pin(head.chain(tail))
}

pub(super) fn stream_to_http_body(stream: BodyStream) -> HttpBody {
    let frame_stream = stream.map(|res| res.map(Frame::data));
    BodyExt::boxed_unsync(StreamBody::new(frame_stream))
}

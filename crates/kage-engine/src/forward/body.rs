//! HTTP body type plus body buffering and streaming helpers.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::HeaderMap;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body as HyperBody, Frame, Incoming, SizeHint};

use crate::addon::BodyStream;
use crate::detect::map_hyper_error;
use crate::error::ProxyError;
use crate::flow::FlowDoneGuard;

pub(crate) type HttpBody = UnsyncBoxBody<Bytes, ProxyError>;

/// Shared slot carrying trailing headers from a streaming [`IncomingStream`] to the outgoing
/// [`HttpBody`] after any `BodyStream` modifiers run.
pub(crate) type SharedTrailers = Arc<Mutex<Option<HeaderMap>>>;

pub(super) fn new_shared_trailers() -> SharedTrailers {
    Arc::new(Mutex::new(None))
}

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

pub(crate) fn full_body_with_trailers(
    bytes: impl Into<Bytes>,
    trailers: Option<HeaderMap>,
) -> HttpBody {
    let data = bytes.into();
    match trailers {
        Some(t) if !t.is_empty() => FullWithTrailers {
            data: (!data.is_empty()).then_some(data),
            trailers: Some(t),
        }
        .boxed_unsync(),
        _ => full_body(data),
    }
}

struct FullWithTrailers {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl HyperBody for FullWithTrailers {
    type Data = Bytes;
    type Error = ProxyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyError>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let len = self.data.as_ref().map_or(0, Bytes::len) as u64;
        SizeHint::with_exact(len)
    }
}

/// `body` without a size hint. On HTTP/1.1 hyper then frames it by the `Content-Length`
/// header (an Intercept edit's typed length), or chunked without one (room for trailers);
/// an exact hint would make hyper frame it by the byte count and drop trailers.
pub(crate) fn unsized_body(body: HttpBody) -> HttpBody {
    Unsized(body).boxed_unsync()
}

struct Unsized(HttpBody);

impl HyperBody for Unsized {
    type Data = Bytes;
    type Error = ProxyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyError>>> {
        Pin::new(&mut self.0).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }
}

/// Lists in `Trailer` every name in `names` it does not list yet: hyper's chunked encoder
/// writes only declared trailer fields.
pub(super) fn declare_trailers<'a>(
    headers: &mut HeaderMap,
    names: impl IntoIterator<Item = &'a str>,
) {
    let declared: Vec<String> = headers
        .get_all(http::header::TRAILER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    let mut missing: Vec<String> = Vec::new();
    for n in names {
        let n = n.to_ascii_lowercase();
        if !declared.contains(&n) && !missing.contains(&n) {
            missing.push(n);
        }
    }
    if !missing.is_empty()
        && let Ok(v) = http::HeaderValue::from_str(&missing.join(", "))
    {
        headers.append(http::header::TRAILER, v);
    }
}

pub(super) enum BufferedOrStream {
    Buffered {
        body: Vec<u8>,
        trailers: Option<HeaderMap>,
    },
    Streamed {
        stream: BodyStream,
        trailers: SharedTrailers,
    },
}

fn merge_trailers(dst: &mut Option<HeaderMap>, src: HeaderMap) {
    if src.is_empty() {
        return;
    }
    match dst {
        Some(existing) => {
            for (k, v) in src {
                if let Some(name) = k {
                    existing.append(name, v);
                }
            }
        }
        None => *dst = Some(src),
    }
}

pub(super) async fn buffer_body_up_to_limit(
    mut incoming: RecvBody,
    limit: usize,
) -> Result<BufferedOrStream, ProxyError> {
    let mut buf = Vec::new();
    let mut trailers: Option<HeaderMap> = None;
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res?;
        match frame.into_data() {
            Ok(data) => {
                if !data.is_empty() {
                    buf.extend_from_slice(&data);
                    if buf.len() >= limit {
                        let shared = new_shared_trailers();
                        if let Some(t) = trailers.take() {
                            *shared.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
                        }
                        let rest = incoming_to_stream(incoming, Arc::clone(&shared));
                        return Ok(BufferedOrStream::Streamed {
                            stream: prepend_stream(buf, rest),
                            trailers: shared,
                        });
                    }
                }
            }
            Err(frame) => {
                if let Ok(t) = frame.into_trailers() {
                    merge_trailers(&mut trailers, t);
                }
            }
        }
    }
    Ok(BufferedOrStream::Buffered {
        body: buf,
        trailers,
    })
}

pub(super) fn incoming_to_stream(incoming: RecvBody, trailers: SharedTrailers) -> BodyStream {
    Box::pin(IncomingStream {
        inner: incoming,
        trailers,
    })
}

struct IncomingStream {
    inner: RecvBody,
    trailers: SharedTrailers,
}

impl Stream for IncomingStream {
    type Item = Result<Bytes, ProxyError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => {
                        if !data.is_empty() {
                            return Poll::Ready(Some(Ok(data)));
                        }
                    }
                    Err(frame) => {
                        if let Ok(t) = frame.into_trailers() {
                            let mut slot = self.trailers.lock().unwrap_or_else(|e| e.into_inner());
                            merge_trailers(&mut slot, t);
                        }
                    }
                },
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

struct StreamWithTrailers {
    stream: BodyStream,
    stream_done: bool,
    trailers: Option<SharedTrailers>,
    _done_guard: Option<FlowDoneGuard>,
}

impl HyperBody for StreamWithTrailers {
    type Data = Bytes;
    type Error = ProxyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyError>>> {
        if !self.stream_done {
            match self.stream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(data))) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                Poll::Ready(Some(Err(e))) => {
                    self.stream_done = true;
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(None) => {
                    self.stream_done = true;
                }
            }
        }
        if let Some(shared) = self.trailers.take()
            && let Some(t) = shared.lock().unwrap_or_else(|e| e.into_inner()).take()
            && !t.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }
}

pub(super) fn stream_to_http_body_with_trailers(
    stream: BodyStream,
    trailers: Option<SharedTrailers>,
    done_guard: Option<FlowDoneGuard>,
) -> HttpBody {
    StreamWithTrailers {
        stream,
        stream_done: false,
        trailers,
        _done_guard: done_guard,
    }
    .boxed_unsync()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsized_body_hides_the_length_but_keeps_trailers() {
        let mut t = HeaderMap::new();
        t.insert("x-checksum", http::HeaderValue::from_static("1"));
        let sized = full_body_with_trailers(b"abc".to_vec(), Some(t.clone()));
        assert_eq!(sized.size_hint().exact(), Some(3), "HTTP/2 still counts it");
        let body = unsized_body(full_body_with_trailers(b"abc".to_vec(), Some(t)));
        assert_eq!(body.size_hint().exact(), None);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let collected = rt.block_on(body.collect()).expect("body");
        assert_eq!(
            collected.trailers().and_then(|t| t.get("x-checksum")),
            Some(&http::HeaderValue::from_static("1"))
        );
        assert_eq!(collected.to_bytes(), &b"abc"[..]);
    }

    #[test]
    fn declare_trailers_adds_only_missing_names() {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::TRAILER,
            http::HeaderValue::from_static("X-Checksum"),
        );
        declare_trailers(&mut h, ["x-checksum", "grpc-status", "Grpc-Status"]);
        let values: Vec<&str> = h
            .get_all(http::header::TRAILER)
            .iter()
            .map(|v| v.to_str().expect("ascii"))
            .collect();
        assert_eq!(values, ["X-Checksum", "grpc-status"]);
    }
}

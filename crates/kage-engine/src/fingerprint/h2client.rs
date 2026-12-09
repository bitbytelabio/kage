//! Request/response adapter over an `http2` client connection (the fingerprint-faithful
//! replacement for hyper's HTTP/2 client): request body pump with flow control, response body
//! with capacity release, trailers.

use std::future;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::BodyExt;
use http2::client::SendRequest;
use http2::{RecvStream, SendStream};
use hyper::body::{Body as _, Frame};

use crate::detect::{h2_unprocessed, map_h2_error};
use crate::error::ProxyError;
use crate::forward::{HttpBody, RecvBody, SendFailure};

/// Sends `req` on the connection behind `sender` and waits for the response head.
pub(crate) async fn send_request(
    sender: SendRequest<Bytes>,
    req: Request<HttpBody>,
) -> Result<Response<RecvBody>, SendFailure> {
    let (parts, body) = req.into_parts();
    let end_of_stream = body.is_end_stream();
    let mut sender = match sender.ready().await {
        Ok(s) => s,
        Err(e) => {
            return Err(SendFailure {
                unprocessed: e.is_go_away() || e.is_io(),
                err: map_h2_error(&e),
                unsent_req: Some(Box::new(Request::from_parts(parts, body))),
            });
        }
    };
    let (response, stream) =
        match sender.send_request(Request::from_parts(parts, ()), end_of_stream) {
            Ok(pair) => pair,
            Err(e) => {
                return Err(SendFailure {
                    unprocessed: e.is_go_away() || e.is_io(),
                    err: map_h2_error(&e),
                    unsent_req: None,
                });
            }
        };
    if !end_of_stream {
        tokio::spawn(pipe_body(body, stream));
    }
    let response = response.await.map_err(|e| SendFailure {
        unprocessed: h2_unprocessed(&e),
        err: map_h2_error(&e),
        unsent_req: None,
    })?;
    Ok(response.map(RecvBody::H2))
}

/// Streams `body` into `stream`, waiting for send capacity; resets the stream on a body error.
async fn pipe_body(mut body: HttpBody, mut stream: SendStream<Bytes>) {
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(f) => f,
            Err(_) => {
                stream.send_reset(http2::Reason::INTERNAL_ERROR);
                return;
            }
        };
        match frame.into_data() {
            Ok(mut data) => {
                while !data.is_empty() {
                    stream.reserve_capacity(data.len());
                    let granted = future::poll_fn(|cx| poll_capacity(&mut stream, cx)).await;
                    let Some(n) = granted else {
                        return;
                    };
                    let chunk = data.split_to(n.min(data.len()));
                    if stream.send_data(chunk, false).is_err() {
                        return;
                    }
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    let _ = stream.send_trailers(trailers);
                    return;
                }
            }
        }
    }
    let _ = stream.send_data(Bytes::new(), true);
}

/// Waits for a non-zero send window; `None` when the stream is gone.
fn poll_capacity(stream: &mut SendStream<Bytes>, cx: &mut Context<'_>) -> Poll<Option<usize>> {
    loop {
        match ready!(stream.poll_capacity(cx)) {
            Some(Ok(0)) => {}
            Some(Ok(n)) => return Poll::Ready(Some(n)),
            Some(Err(_)) | None => return Poll::Ready(None),
        }
    }
}

/// Polls the next frame of an `http2` response body, releasing flow-control capacity as data
/// is handed out.
pub(crate) fn poll_frame(
    stream: &mut RecvStream,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Frame<Bytes>, ProxyError>>> {
    match ready!(stream.poll_data(cx)) {
        Some(Ok(data)) => {
            let _ = stream.flow_control().release_capacity(data.len());
            Poll::Ready(Some(Ok(Frame::data(data))))
        }
        Some(Err(e)) => Poll::Ready(Some(Err(map_h2_error(&e)))),
        None => match ready!(stream.poll_trailers(cx)) {
            Ok(Some(trailers)) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
            Ok(None) => Poll::Ready(None),
            Err(e) => Poll::Ready(Some(Err(map_h2_error(&e)))),
        },
    }
}

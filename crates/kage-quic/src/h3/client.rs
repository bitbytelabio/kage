//! HTTP/3 client over a quinn connection, shaped by a [`ClientSpec`].

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use quinn::{Connection, SendStream};

use super::body::{self, RecvBody};
use super::error::H3Error;
use super::frame::{self, StreamReader};
use super::spec::{self, ClientSpec, ExtraFrame, SettingEntry, UniKind};
use crate::qpack::{self, Decoder};
use crate::varint;

struct ClientShared {
    conn: Connection,
    pseudo_order: Vec<String>,
    huffman: bool,
    decoder: Arc<Decoder>,
    goaway: AtomicBool,
    closed: AtomicBool,
    priority_update: Option<String>,
    control: tokio::sync::Mutex<Option<SendStream>>,
    // Critical streams stay open for the connection's lifetime: dropping them would finish them.
    _streams: Mutex<Vec<SendStream>>,
}

impl Drop for ClientShared {
    fn drop(&mut self) {
        self.conn.close(frame::code(frame::H3_NO_ERROR), b"");
    }
}

/// Sends requests on one HTTP/3 connection. Cheap to clone; the connection closes when the
/// last clone and every response body are dropped.
#[derive(Clone)]
pub struct SendRequest {
    inner: Arc<ClientShared>,
}

/// Drives the connection's control and QPACK streams; spawn it next to [`SendRequest`].
pub struct ClientDriver {
    fut: Pin<Box<dyn Future<Output = Result<(), H3Error>> + Send>>,
}

impl Future for ClientDriver {
    type Output = Result<(), H3Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.fut.as_mut().poll(cx)
    }
}

fn settings_frame(settings: &[SettingEntry]) -> Vec<u8> {
    let mut payload = Vec::new();
    for s in settings {
        match s {
            SettingEntry::Known { id, value } => {
                varint::put(&mut payload, *id);
                varint::put(&mut payload, *value);
            }
            SettingEntry::Grease { value } => {
                varint::put(&mut payload, spec::random_grease_id());
                varint::put(&mut payload, *value);
            }
        }
    }
    frame::frame(frame::SETTINGS, &payload)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS random source");
    b
}

/// Opens the client's unidirectional streams in `spec.uni_order` and returns the request
/// handle plus the driver future.
pub async fn handshake(
    conn: Connection,
    spec: &ClientSpec,
) -> Result<(SendRequest, ClientDriver), H3Error> {
    let decoder = Arc::new(Decoder::new(
        spec.setting(spec::SETTINGS_QPACK_MAX_TABLE_CAPACITY)
            .unwrap_or(0),
        spec.setting(spec::SETTINGS_QPACK_BLOCKED_STREAMS)
            .unwrap_or(0),
        spec.setting(spec::SETTINGS_MAX_FIELD_SECTION_SIZE),
    ));
    let mut order = Vec::with_capacity(spec.uni_order.len().max(3));
    for &kind in &spec.uni_order {
        if kind == UniKind::Grease || !order.contains(&kind) {
            order.push(kind);
        }
    }
    for required in [
        UniKind::Control,
        UniKind::QpackEncoder,
        UniKind::QpackDecoder,
    ] {
        if !order.contains(&required) {
            order.push(required);
        }
    }
    let mut streams = Vec::new();
    let mut control = None;
    let mut decoder_stream = None;
    for kind in order {
        let mut s = conn.open_uni().await?;
        match kind {
            UniKind::Control => {
                let mut buf = Vec::new();
                varint::put(&mut buf, frame::STREAM_CONTROL);
                buf.extend_from_slice(&settings_frame(&spec.settings));
                for extra in &spec.control_extra {
                    match extra {
                        ExtraFrame::Grease { len } => buf.extend_from_slice(&frame::frame(
                            spec::random_grease_id(),
                            &random_bytes(*len),
                        )),
                        ExtraFrame::Raw { ty, payload } => {
                            buf.extend_from_slice(&frame::frame(*ty, payload));
                        }
                    }
                }
                s.write_all(&buf).await?;
                control = Some(s);
            }
            UniKind::QpackEncoder => {
                s.write_all(&[frame::STREAM_QPACK_ENCODER as u8]).await?;
                streams.push(s);
            }
            UniKind::QpackDecoder => {
                s.write_all(&[frame::STREAM_QPACK_DECODER as u8]).await?;
                decoder_stream = Some(s);
            }
            UniKind::Grease => {
                let mut buf = Vec::new();
                varint::put(&mut buf, spec::random_grease_id());
                buf.extend_from_slice(&random_bytes(8));
                s.write_all(&buf).await?;
                s.finish()?;
            }
        }
    }
    let decoder_stream = decoder_stream.expect("the decoder stream is always opened above");
    let inner = Arc::new(ClientShared {
        conn: conn.clone(),
        pseudo_order: spec.pseudo_order.clone(),
        huffman: spec.huffman,
        decoder: decoder.clone(),
        goaway: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        priority_update: spec.priority_update.clone(),
        control: tokio::sync::Mutex::new(control),
        _streams: Mutex::new(streams),
    });
    let shared = Arc::downgrade(&inner);
    let fut = Box::pin(drive(conn, decoder, decoder_stream, shared));
    Ok((SendRequest { inner }, ClientDriver { fut }))
}

async fn drive(
    conn: Connection,
    decoder: Arc<Decoder>,
    decoder_stream: SendStream,
    shared: std::sync::Weak<ClientShared>,
) -> Result<(), H3Error> {
    let seen_uni = Arc::new(AtomicU8::new(0));
    let accept = async {
        loop {
            let recv = conn.accept_uni().await?;
            tokio::spawn(peer_uni(
                conn.clone(),
                recv,
                decoder.clone(),
                shared.clone(),
                Arc::clone(&seen_uni),
            ));
        }
    };
    let (res, from_decoder_writer) = tokio::select! {
        r = super::decoder_writer(&decoder, decoder_stream) => (r, true),
        r = accept => (r, false),
    };
    if let Some(s) = shared.upgrade() {
        s.closed.store(true, Ordering::Release);
    }
    decoder.close();
    if from_decoder_writer && res.is_err() && conn.close_reason().is_none() {
        // RFC 9204 §4.2: failure/closure of our critical QPACK decoder stream must close the
        // connection so pooled callers redial instead of hitting DecodeError::Closed forever.
        conn.close(
            frame::code(frame::H3_CLOSED_CRITICAL_STREAM),
            b"qpack decoder stream closed",
        );
    }
    match res {
        Err(H3Error::Connection(
            quinn::ConnectionError::LocallyClosed | quinn::ConnectionError::ApplicationClosed(_),
        )) => Ok(()),
        other => other,
    }
}

fn close(conn: &Connection, e: &H3Error) {
    if let Some((code, reason)) = e.connection_error() {
        conn.close(frame::code(code), reason.as_bytes());
    }
}

async fn peer_uni(
    conn: Connection,
    recv: quinn::RecvStream,
    decoder: Arc<Decoder>,
    shared: std::sync::Weak<ClientShared>,
    seen_uni: Arc<AtomicU8>,
) {
    let mut reader = StreamReader::new(recv);
    let res = async {
        let Some(ty) = reader.varint().await? else {
            return Ok(());
        };
        let claim = |bit: u8, name: &str| -> Result<(), H3Error> {
            if seen_uni.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
                return Err(H3Error::protocol(
                    frame::H3_STREAM_CREATION_ERROR,
                    format!("duplicate {name} stream"),
                ));
            }
            Ok(())
        };
        match ty {
            frame::STREAM_CONTROL => {
                claim(1 << 0, "control")?;
                control_stream(&mut reader, &shared)
                    .await
                    .map_err(|e| super::critical_stream_err(e, "control"))?;
                Err(H3Error::protocol(
                    frame::H3_CLOSED_CRITICAL_STREAM,
                    "control stream closed",
                ))
            }
            frame::STREAM_QPACK_ENCODER => {
                claim(1 << 1, "qpack encoder")?;
                while let Some(chunk) = reader
                    .raw(64 * 1024)
                    .await
                    .map_err(|e| super::critical_stream_err(e, "qpack encoder"))?
                {
                    decoder.feed_encoder(&chunk)?;
                }
                Err(H3Error::protocol(
                    frame::H3_CLOSED_CRITICAL_STREAM,
                    "qpack encoder stream closed",
                ))
            }
            frame::STREAM_QPACK_DECODER => {
                claim(1 << 2, "qpack decoder")?;
                while reader
                    .raw(64 * 1024)
                    .await
                    .map_err(|e| super::critical_stream_err(e, "qpack decoder"))?
                    .is_some()
                {}
                Err(H3Error::protocol(
                    frame::H3_CLOSED_CRITICAL_STREAM,
                    "qpack decoder stream closed",
                ))
            }
            frame::STREAM_PUSH => Err(H3Error::protocol(
                frame::H3_ID_ERROR,
                "push stream without MAX_PUSH_ID",
            )),
            _ => {
                let _ = reader
                    .recv
                    .stop(frame::code(frame::H3_STREAM_CREATION_ERROR));
                Ok(())
            }
        }
    }
    .await;
    if let Err(e) = res {
        close(&conn, &e);
    }
}

async fn control_stream(
    reader: &mut StreamReader,
    shared: &std::sync::Weak<ClientShared>,
) -> Result<(), H3Error> {
    let mut first = true;
    while let Some((ty, len)) = reader.frame_header().await? {
        if first {
            if ty != frame::SETTINGS {
                return Err(H3Error::protocol(
                    frame::H3_MISSING_SETTINGS,
                    "first control frame is not SETTINGS",
                ));
            }
            let payload = reader.bytes(len).await?;
            spec::parse_settings(&payload)
                .ok_or_else(|| H3Error::protocol(frame::H3_SETTINGS_ERROR, "bad SETTINGS"))?;
            first = false;
            continue;
        }
        match ty {
            frame::SETTINGS => {
                return Err(H3Error::protocol(
                    frame::H3_FRAME_UNEXPECTED,
                    "second SETTINGS frame",
                ));
            }
            frame::DATA | frame::HEADERS | frame::PUSH_PROMISE => {
                return Err(H3Error::protocol(
                    frame::H3_FRAME_UNEXPECTED,
                    "request frame on the control stream",
                ));
            }
            frame::GOAWAY => {
                reader.skip(len).await?;
                if let Some(s) = shared.upgrade() {
                    s.goaway.store(true, Ordering::Release);
                }
            }
            _ => reader.skip(len).await?,
        }
    }
    Ok(())
}

/// A response read whole by [`ResponseReader::read`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawResponse {
    pub status: u16,
    /// Regular fields in received order, then trailers.
    pub headers: Vec<(String, String)>,
    /// The body as received (content encoding untouched).
    pub body: Vec<u8>,
    /// `body` was cut at the read limit.
    pub truncated: bool,
    /// When the final response head was decoded.
    pub head_at: std::time::Instant,
    /// When the stream ended (or the body hit the limit).
    pub end_at: std::time::Instant,
}

/// A request stream whose bytes the caller writes itself (Repeater raw, Intruder).
pub struct RawStream {
    pub send: SendStream,
    pub recv: ResponseReader,
}

/// Reads the response of a [`RawStream`].
pub struct ResponseReader {
    reader: StreamReader,
    decoder: Arc<Decoder>,
    stream_id: u64,
    shared: Arc<ClientShared>,
    finished: bool,
}

impl Drop for ResponseReader {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self
                .reader
                .recv
                .stop(frame::code(frame::H3_REQUEST_CANCELLED));
            self.decoder.cancel_stream(self.stream_id);
        }
    }
}

impl ResponseReader {
    /// The QUIC stream id.
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Reads the final response; the body is cut at `max_response` bytes.
    pub async fn read(mut self, max_response: usize) -> Result<RawResponse, H3Error> {
        let res = self.read_inner(max_response).await;
        match &res {
            Ok(_) => self.finished = true,
            Err(e) => {
                if e.connection_error().is_some()
                    || matches!(e, H3Error::Connection(_) | H3Error::Closed)
                {
                    close(&self.shared.conn, e);
                    self.finished = true;
                }
            }
        }
        res
    }

    async fn read_inner(&mut self, max_response: usize) -> Result<RawResponse, H3Error> {
        let (status, fields) = read_head(&mut self.reader, &self.decoder, self.stream_id).await?;
        let head_at = std::time::Instant::now();
        let mut out = RawResponse {
            status: status.as_u16(),
            headers: fields.iter().map(|(n, v)| lossy(n, v)).collect(),
            body: Vec::new(),
            truncated: false,
            head_at,
            end_at: head_at,
        };
        while let Some((ty, len)) = self.reader.frame_header().await? {
            match ty {
                frame::DATA => {
                    let mut left = len;
                    while left > 0 {
                        let c = self.reader.chunk(left).await?;
                        left -= c.len() as u64;
                        let room = max_response.saturating_sub(out.body.len());
                        if c.len() > room {
                            out.body.extend_from_slice(&c[..room]);
                            out.truncated = true;
                            let _ = self
                                .reader
                                .recv
                                .stop(frame::code(frame::H3_REQUEST_CANCELLED));
                            self.decoder.cancel_stream(self.stream_id);
                            self.finished = true;
                            out.end_at = std::time::Instant::now();
                            return Ok(out);
                        }
                        out.body.extend_from_slice(&c);
                    }
                }
                frame::HEADERS => {
                    let block = self.reader.bytes(len).await?;
                    let s = self.decoder.decode(self.stream_id, &block).await?;
                    out.headers
                        .extend(s.fields.iter().map(|(n, v)| lossy(n, v)));
                    break;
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
                _ => self.reader.skip(len).await?,
            }
        }
        out.end_at = std::time::Instant::now();
        Ok(out)
    }
}

fn lossy(n: &[u8], v: &[u8]) -> (String, String) {
    (
        String::from_utf8_lossy(n).into_owned(),
        String::from_utf8_lossy(v).into_owned(),
    )
}

/// Reads frames up to the final (non-1xx) HEADERS: `(status, regular fields)`.
async fn read_head(
    reader: &mut StreamReader,
    decoder: &Decoder,
    stream_id: u64,
) -> Result<(StatusCode, Vec<(Vec<u8>, Vec<u8>)>), H3Error> {
    loop {
        let Some((ty, len)) = reader.frame_header().await? else {
            return Err(H3Error::protocol(
                frame::H3_REQUEST_INCOMPLETE,
                "stream ended before the response headers",
            ));
        };
        match ty {
            frame::HEADERS => {
                let block = reader.bytes(len).await?;
                let section = decoder.decode(stream_id, &block).await?;
                let mut status = None;
                let mut fields = Vec::with_capacity(section.fields.len());
                for (n, v) in section.fields {
                    if n == b":status" {
                        if status.is_some() || !fields.is_empty() {
                            return Err(H3Error::protocol(
                                frame::H3_MESSAGE_ERROR,
                                "duplicate or late :status pseudo-header",
                            ));
                        }
                        status = StatusCode::from_bytes(&v).ok();
                        if status.is_none() {
                            return Err(H3Error::protocol(
                                frame::H3_MESSAGE_ERROR,
                                "invalid :status pseudo-header",
                            ));
                        }
                    } else if n.first() == Some(&b':') {
                        return Err(H3Error::protocol(
                            frame::H3_MESSAGE_ERROR,
                            "unexpected pseudo-header in a response",
                        ));
                    } else if n.iter().any(u8::is_ascii_uppercase) {
                        return Err(H3Error::protocol(
                            frame::H3_MESSAGE_ERROR,
                            "uppercase header name in HTTP/3 response",
                        ));
                    } else {
                        fields.push((n, v));
                    }
                }
                let status = status.ok_or_else(|| {
                    H3Error::protocol(frame::H3_MESSAGE_ERROR, "response without :status")
                })?;
                if status.is_informational() {
                    continue;
                }
                return Ok((status, fields));
            }
            frame::DATA
            | frame::PUSH_PROMISE
            | frame::SETTINGS
            | frame::GOAWAY
            | frame::MAX_PUSH_ID
            | frame::CANCEL_PUSH => {
                return Err(H3Error::protocol(
                    frame::H3_FRAME_UNEXPECTED,
                    format!("unexpected frame 0x{ty:x} before response headers"),
                ));
            }
            _ => reader.skip(len).await?,
        }
    }
}

impl SendRequest {
    /// The connection is closed or the server sent GOAWAY.
    pub fn is_closed(&self) -> bool {
        self.inner.conn.close_reason().is_some()
            || self.inner.goaway.load(Ordering::Acquire)
            || self.inner.closed.load(Ordering::Acquire)
    }

    /// The underlying QUIC connection.
    pub fn connection(&self) -> &Connection {
        &self.inner.conn
    }

    fn request_fields(&self, parts: &http::request::Parts) -> Vec<(Vec<u8>, Vec<u8>)> {
        let uri = &parts.uri;
        let host = parts
            .headers
            .get(http::header::HOST)
            .map(|h| h.as_bytes().to_vec());
        let authority = uri
            .authority()
            .map(|a| a.as_str().as_bytes().to_vec())
            .or(host)
            .unwrap_or_default();
        let connect = parts.method == http::Method::CONNECT;
        let mut order: Vec<&str> = Vec::with_capacity(4);
        for p in self.inner.pseudo_order.iter().map(String::as_str) {
            if matches!(p, ":method" | ":scheme" | ":authority" | ":path") && !order.contains(&p) {
                order.push(p);
            }
        }
        for p in [":method", ":scheme", ":authority", ":path"] {
            if !order.contains(&p) {
                order.push(p);
            }
        }
        let mut fields = Vec::with_capacity(order.len() + parts.headers.len());
        for p in order {
            let v = match p {
                ":method" => parts.method.as_str().as_bytes().to_vec(),
                ":scheme" if !connect => uri.scheme_str().unwrap_or("https").as_bytes().to_vec(),
                ":authority" => authority.clone(),
                ":path" if !connect => uri
                    .path_and_query()
                    .map_or("/", |p| p.as_str())
                    .as_bytes()
                    .to_vec(),
                _ => continue,
            };
            fields.push((p.as_bytes().to_vec(), v));
        }
        for (n, v) in &parts.headers {
            // A `host` that differs from `:authority` is a deliberate edit: it goes out as is.
            if (n == http::header::HOST && v.as_bytes() == authority.as_slice())
                || body::is_connection_specific(n.as_str(), v.as_bytes())
            {
                continue;
            }
            fields.push((n.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        fields
    }

    /// Sends a request and returns the response head with a streaming body.
    pub async fn send<B>(&self, req: Request<B>) -> Result<Response<RecvBody>, H3Error>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: std::fmt::Display + Send,
    {
        let (parts, req_body) = req.into_parts();
        let fields = self.request_fields(&parts);
        let (mut send, recv) = self.inner.conn.open_bi().await?;
        let stream_id = u64::from(recv.id());
        if let Some(priority) = &self.inner.priority_update
            && let Some(control) = self.inner.control.lock().await.as_mut()
        {
            let mut payload = Vec::with_capacity(8 + priority.len());
            varint::put(&mut payload, stream_id);
            payload.extend_from_slice(priority.as_bytes());
            if let Err(e) = control
                .write_all(&frame::frame(frame::PRIORITY_UPDATE_REQUEST, &payload))
                .await
            {
                self.inner.closed.store(true, Ordering::Release);
                if self.inner.conn.close_reason().is_none() {
                    self.inner.conn.close(
                        frame::code(frame::H3_CLOSED_CRITICAL_STREAM),
                        b"control stream write failed",
                    );
                }
                return Err(e.into());
            }
        }
        struct HeadGuard<'a> {
            reader: Option<StreamReader>,
            decoder: &'a Decoder,
            stream_id: u64,
            close_conn: bool,
        }
        impl Drop for HeadGuard<'_> {
            fn drop(&mut self) {
                if let Some(mut reader) = self.reader.take()
                    && !self.close_conn
                {
                    let _ = reader.recv.stop(frame::code(frame::H3_REQUEST_CANCELLED));
                    self.decoder.cancel_stream(self.stream_id);
                }
            }
        }
        let mut guard = HeadGuard {
            reader: Some(StreamReader::new(recv)),
            decoder: &self.inner.decoder,
            stream_id,
            close_conn: false,
        };
        let block = qpack::encode_fields(&fields, self.inner.huffman);
        if let Err(e) = send
            .write_all(&frame::frame(frame::HEADERS, &block))
            .await
            .map_err(H3Error::from)
        {
            if e.connection_error().is_some()
                || matches!(e, H3Error::Connection(_) | H3Error::Closed)
            {
                close(&self.inner.conn, &e);
                guard.close_conn = true;
            }
            return Err(e);
        }
        // Drive the request body concurrently with reading response headers so early server
        // responses (e.g. 401/413 + STOP_SENDING) are never lost and full-duplex streams cannot
        // deadlock on flow-control windows.
        let huffman = self.inner.huffman;
        tokio::spawn(async move {
            if body::send_body(&mut send, req_body, huffman).await.is_ok() {
                let _ = send.finish();
            } else {
                let _ = send.reset(frame::code(frame::H3_REQUEST_CANCELLED));
            }
        });
        let (status, head) = match read_head(
            guard.reader.as_mut().expect("reader held until RecvBody"),
            &self.inner.decoder,
            stream_id,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                if e.connection_error().is_some()
                    || matches!(e, H3Error::Connection(_) | H3Error::Closed)
                {
                    close(&self.inner.conn, &e);
                    guard.close_conn = true;
                }
                return Err(e);
            }
        };
        let mut builder = Response::builder()
            .status(status)
            .version(http::Version::HTTP_3);
        let headers = builder.headers_mut().expect("builder has no error yet");
        for (n, v) in head {
            let (Ok(n), Ok(v)) = (
                http::HeaderName::from_bytes(&n),
                http::HeaderValue::from_bytes(&v),
            ) else {
                return Err(H3Error::protocol(
                    frame::H3_MESSAGE_ERROR,
                    "invalid response field",
                ));
            };
            headers.append(n, v);
        }
        let reader = guard.reader.take().expect("reader held until RecvBody");
        let keep: Arc<dyn Any + Send + Sync> = self.inner.clone();
        let body = RecvBody::spawn(
            self.inner.conn.clone(),
            reader,
            self.inner.decoder.clone(),
            stream_id,
            Some(keep),
        );
        builder
            .body(body)
            .map_err(|e| H3Error::protocol(frame::H3_MESSAGE_ERROR, e.to_string()))
    }

    /// Opens a request stream for raw writes.
    pub async fn open_raw(&self) -> Result<RawStream, H3Error> {
        let (send, recv) = self.inner.conn.open_bi().await?;
        let stream_id = u64::from(recv.id());
        Ok(RawStream {
            send,
            recv: ResponseReader {
                reader: StreamReader::new(recv),
                decoder: self.inner.decoder.clone(),
                stream_id,
                shared: self.inner.clone(),
                finished: false,
            },
        })
    }
}

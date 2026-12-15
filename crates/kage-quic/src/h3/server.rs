//! HTTP/3 server over a quinn connection; also captures how the client opened the connection
//! (for fingerprint mirroring).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use quinn::{Connection, SendStream};
use tokio::sync::{mpsc, watch};

use super::body::{self, RecvBody};
use super::error::H3Error;
use super::frame::{self, StreamReader};
use super::spec::{self, ClientH3Capture, SettingEntry};
use crate::qpack::{self, Decoder};
use crate::varint;

const CAPTURE_CONTROL_MAX: usize = 4096;
const CAPTURE_DEADLINE: Duration = Duration::from_millis(300);

/// Settings a kage server advertises: no dynamic table, so clients never block on us.
pub fn default_server_settings() -> Vec<SettingEntry> {
    vec![
        SettingEntry::Known {
            id: spec::SETTINGS_QPACK_MAX_TABLE_CAPACITY,
            value: 0,
        },
        SettingEntry::Known {
            id: spec::SETTINGS_QPACK_BLOCKED_STREAMS,
            value: 0,
        },
    ]
}

type Incoming = Result<(Request<RecvBody>, ResponseSender), H3Error>;

/// A server-side HTTP/3 connection.
pub struct ServerConn {
    conn: Connection,
    rx: mpsc::Receiver<Incoming>,
    capture: watch::Receiver<Option<ClientH3Capture>>,
    _streams: Vec<SendStream>,
}

/// Writes the response of one request.
pub struct ResponseSender {
    send: Option<SendStream>,
}

impl Drop for ResponseSender {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(frame::code(frame::H3_INTERNAL_ERROR));
        }
    }
}

#[derive(Default)]
struct CaptureState {
    control: Vec<u8>,
    uni: Vec<(u64, u64)>,
    first: Option<(Vec<String>, bool)>,
    settings_done: bool,
    published: bool,
}

struct Capture {
    state: Mutex<CaptureState>,
    tx: watch::Sender<Option<ClientH3Capture>>,
}

impl Capture {
    fn with<R>(&self, f: impl FnOnce(&mut CaptureState) -> R) -> R {
        let mut st = self
            .state
            .lock()
            .expect("capture state is only mutated by non-panicking code");
        let r = f(&mut st);
        self.publish(&mut st, false);
        r
    }

    fn publish(&self, st: &mut CaptureState, force: bool) {
        if st.published || !(force || (st.settings_done && st.first.is_some())) {
            return;
        }
        st.published = true;
        let mut uni = st.uni.clone();
        uni.sort_unstable();
        let (first_fields, literal_huffman) = st.first.clone().unwrap_or_default();
        let _ = self.tx.send(Some(ClientH3Capture {
            control: st.control.clone(),
            uni_types: uni.into_iter().map(|(_, t)| t).collect(),
            first_fields,
            literal_huffman,
        }));
    }

    fn force(&self) {
        let mut st = self
            .state
            .lock()
            .expect("capture state is only mutated by non-panicking code");
        self.publish(&mut st, true);
    }
}

/// Starts serving HTTP/3 on an accepted connection.
pub async fn accept(conn: Connection, settings: Vec<SettingEntry>) -> Result<ServerConn, H3Error> {
    let setting = |id: u64| {
        settings.iter().find_map(|s| match s {
            SettingEntry::Known { id: i, value } if *i == id => Some(*value),
            _ => None,
        })
    };
    let decoder = Arc::new(Decoder::new(
        setting(spec::SETTINGS_QPACK_MAX_TABLE_CAPACITY).unwrap_or(0),
        setting(spec::SETTINGS_QPACK_BLOCKED_STREAMS).unwrap_or(0),
        setting(spec::SETTINGS_MAX_FIELD_SECTION_SIZE),
    ));
    let mut control = conn.open_uni().await?;
    let mut payload = Vec::new();
    for s in &settings {
        let (id, value) = match s {
            SettingEntry::Known { id, value } => (*id, *value),
            SettingEntry::Grease { value } => (spec::random_grease_id(), *value),
        };
        varint::put(&mut payload, id);
        varint::put(&mut payload, value);
    }
    let mut buf = vec![frame::STREAM_CONTROL as u8];
    buf.extend_from_slice(&frame::frame(frame::SETTINGS, &payload));
    control.write_all(&buf).await?;
    let mut encoder = conn.open_uni().await?;
    encoder
        .write_all(&[frame::STREAM_QPACK_ENCODER as u8])
        .await?;
    let mut decoder_stream = conn.open_uni().await?;
    decoder_stream
        .write_all(&[frame::STREAM_QPACK_DECODER as u8])
        .await?;

    let (cap_tx, cap_rx) = watch::channel(None);
    let capture = Arc::new(Capture {
        state: Mutex::new(CaptureState::default()),
        tx: cap_tx,
    });
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn({
        let capture = capture.clone();
        async move {
            tokio::time::sleep(CAPTURE_DEADLINE).await;
            capture.force();
        }
    });
    tokio::spawn(drive(conn.clone(), decoder, decoder_stream, capture, tx));
    Ok(ServerConn {
        conn,
        rx,
        capture: cap_rx,
        _streams: vec![control, encoder],
    })
}

async fn drive(
    conn: Connection,
    decoder: Arc<Decoder>,
    decoder_stream: SendStream,
    capture: Arc<Capture>,
    tx: mpsc::Sender<Incoming>,
) {
    let seen_uni = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let uni = async {
        loop {
            let recv = conn.accept_uni().await?;
            tokio::spawn(peer_uni(
                conn.clone(),
                recv,
                decoder.clone(),
                capture.clone(),
                Arc::clone(&seen_uni),
            ));
        }
    };
    let bi = async {
        loop {
            let (send, recv) = conn.accept_bi().await?;
            tokio::spawn(request(
                conn.clone(),
                send,
                recv,
                decoder.clone(),
                capture.clone(),
                tx.clone(),
            ));
        }
    };
    let (res, from_decoder_writer): (Result<(), H3Error>, bool) = tokio::select! {
        r = super::decoder_writer(&decoder, decoder_stream) => (r, true),
        r = uni => (r, false),
        r = bi => (r, false),
        () = tx.closed() => {
            conn.close(frame::code(frame::H3_NO_ERROR), b"");
            (Ok(()), false)
        }
    };
    decoder.close();
    if from_decoder_writer && res.is_err() && conn.close_reason().is_none() {
        // RFC 9204 §4.2: failure/closure of our critical QPACK decoder stream must close the
        // connection so the peer sees H3_CLOSED_CRITICAL_STREAM.
        conn.close(
            frame::code(frame::H3_CLOSED_CRITICAL_STREAM),
            b"qpack decoder stream closed",
        );
    }
    if let Err(e) = res {
        match e {
            H3Error::Protocol { code, reason } => conn.close(frame::code(code), reason.as_bytes()),
            H3Error::Connection(_) => {}
            other => {
                let _ = tx.send(Err(other)).await;
            }
        }
    }
}

async fn peer_uni(
    conn: Connection,
    recv: quinn::RecvStream,
    decoder: Arc<Decoder>,
    capture: Arc<Capture>,
    seen_uni: Arc<std::sync::atomic::AtomicU8>,
) {
    let id = u64::from(recv.id());
    let mut reader = StreamReader::new(recv);
    let res = async {
        let Some(ty) = reader.varint().await? else {
            return Ok(());
        };
        let claim = |bit: u8, name: &str| -> Result<(), H3Error> {
            if seen_uni.fetch_or(bit, std::sync::atomic::Ordering::AcqRel) & bit != 0 {
                return Err(H3Error::protocol(
                    frame::H3_STREAM_CREATION_ERROR,
                    format!("duplicate {name} stream"),
                ));
            }
            Ok(())
        };
        let record_uni = || {
            capture.with(|st| {
                if !st.published {
                    st.uni.push((id, ty));
                }
            });
        };
        match ty {
            frame::STREAM_CONTROL => {
                claim(1 << 0, "control")?;
                record_uni();
                control(&mut reader, &capture)
                    .await
                    .map_err(|e| super::critical_stream_err(e, "control"))?;
                Err(H3Error::protocol(
                    frame::H3_CLOSED_CRITICAL_STREAM,
                    "control stream closed",
                ))
            }
            frame::STREAM_QPACK_ENCODER => {
                claim(1 << 1, "qpack encoder")?;
                record_uni();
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
                record_uni();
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
                frame::H3_STREAM_CREATION_ERROR,
                "client opened a push stream",
            )),
            _ => {
                record_uni();
                let _ = reader
                    .recv
                    .stop(frame::code(frame::H3_STREAM_CREATION_ERROR));
                Ok(())
            }
        }
    }
    .await;
    if let Err(H3Error::Protocol { code, reason }) = res {
        conn.close(frame::code(code), reason.as_bytes());
    }
}

/// Reads the client's control stream, recording only validated frames for the capture.
async fn control(reader: &mut StreamReader, capture: &Capture) -> Result<(), H3Error> {
    let mut buf: Vec<u8> = Vec::new();
    let mut first = true;
    while let Some(chunk) = reader.raw(64 * 1024).await? {
        buf.extend_from_slice(&chunk);
        let mut validated: Vec<u8> = Vec::new();
        let mut saw_settings = false;
        loop {
            let mut p = &buf[..];
            let (Some(ty), Some(len)) = (varint::take(&mut p), varint::take(&mut p)) else {
                break;
            };
            if len > frame::MAX_FRAME {
                return Err(H3Error::protocol(
                    frame::H3_FRAME_ERROR,
                    "control frame too large",
                ));
            }
            let Some(payload) = p.get(..len as usize) else {
                break;
            };
            if first {
                if ty != frame::SETTINGS {
                    return Err(H3Error::protocol(
                        frame::H3_MISSING_SETTINGS,
                        "first control frame is not SETTINGS",
                    ));
                }
                spec::parse_settings(payload)
                    .ok_or_else(|| H3Error::protocol(frame::H3_SETTINGS_ERROR, "bad SETTINGS"))?;
                first = false;
                saw_settings = true;
            } else if matches!(
                ty,
                frame::SETTINGS | frame::DATA | frame::HEADERS | frame::PUSH_PROMISE
            ) {
                return Err(H3Error::protocol(
                    frame::H3_FRAME_UNEXPECTED,
                    "unexpected frame on the control stream",
                ));
            }
            let used = buf.len() - p.len() + len as usize;
            if validated.len() + used <= CAPTURE_CONTROL_MAX {
                validated.extend_from_slice(&buf[..used]);
            }
            buf.drain(..used);
        }
        if !validated.is_empty() || saw_settings {
            capture.with(|st| {
                if st.published {
                    return;
                }
                if st.control.is_empty() {
                    st.control.push(frame::STREAM_CONTROL as u8);
                }
                let room = CAPTURE_CONTROL_MAX.saturating_sub(st.control.len());
                if validated.len() <= room {
                    st.control.extend_from_slice(&validated);
                } else {
                    // Append as many whole validated frames as fit in CAPTURE_CONTROL_MAX.
                    let mut q = &validated[..];
                    while !q.is_empty() {
                        let start = q;
                        let Some(_ty) = varint::take(&mut q) else {
                            break;
                        };
                        let Some(len) = varint::take(&mut q).and_then(|l| usize::try_from(l).ok())
                        else {
                            break;
                        };
                        let Some(rest) = q.get(len..) else {
                            break;
                        };
                        let frame_len = start.len() - rest.len();
                        let left = CAPTURE_CONTROL_MAX.saturating_sub(st.control.len());
                        if frame_len <= left {
                            st.control.extend_from_slice(&start[..frame_len]);
                        }
                        q = rest;
                    }
                }
                if saw_settings {
                    st.settings_done = true;
                }
            });
        }
    }
    Ok(())
}

fn malformed(send: &mut SendStream, reader: &mut StreamReader, decoder: &Decoder, stream_id: u64) {
    let _ = send.reset(frame::code(frame::H3_MESSAGE_ERROR));
    let _ = reader.recv.stop(frame::code(frame::H3_MESSAGE_ERROR));
    decoder.cancel_stream(stream_id);
}

async fn request(
    conn: Connection,
    mut send: SendStream,
    recv: quinn::RecvStream,
    decoder: Arc<Decoder>,
    capture: Arc<Capture>,
    tx: mpsc::Sender<Incoming>,
) {
    let stream_id = u64::from(recv.id());
    let mut reader = StreamReader::new(recv);
    let section = loop {
        match reader.frame_header().await {
            Ok(Some((frame::HEADERS, len))) => {
                let block = match reader.bytes(len).await {
                    Ok(b) => b,
                    Err(e) => {
                        if let Some((code, reason)) = e.connection_error() {
                            conn.close(frame::code(code), reason.as_bytes());
                            return;
                        }
                        return malformed(&mut send, &mut reader, &decoder, stream_id);
                    }
                };
                match decoder.decode(stream_id, &block).await {
                    Ok(s) => break s,
                    Err(e) => {
                        let err: H3Error = e.into();
                        if let Some((code, reason)) = err.connection_error() {
                            conn.close(frame::code(code), reason.as_bytes());
                        } else {
                            malformed(&mut send, &mut reader, &decoder, stream_id);
                        }
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                }
            }
            Ok(Some((
                frame::PUSH_PROMISE
                | frame::SETTINGS
                | frame::GOAWAY
                | frame::MAX_PUSH_ID
                | frame::CANCEL_PUSH,
                _,
            ))) => {
                conn.close(
                    frame::code(frame::H3_FRAME_UNEXPECTED),
                    b"control frame on request stream",
                );
                return;
            }
            Ok(Some((frame::DATA, _))) | Ok(None) => {
                return malformed(&mut send, &mut reader, &decoder, stream_id);
            }
            Err(e) => {
                if let Some((code, reason)) = e.connection_error() {
                    conn.close(frame::code(code), reason.as_bytes());
                    return;
                }
                return malformed(&mut send, &mut reader, &decoder, stream_id);
            }
            Ok(Some((_, len))) => {
                if let Err(e) = reader.skip(len).await {
                    if let Some((code, reason)) = e.connection_error() {
                        conn.close(frame::code(code), reason.as_bytes());
                    } else {
                        let _ = reader.recv.stop(frame::code(frame::H3_REQUEST_CANCELLED));
                        decoder.cancel_stream(stream_id);
                    }
                    return;
                }
            }
        }
    };
    let mut method = None;
    let mut scheme = None;
    let mut authority = None;
    let mut path = None;
    let mut headers = http::HeaderMap::new();
    let mut regular = false;
    for (n, v) in &section.fields {
        let slot = match n.as_slice() {
            b":method" => &mut method,
            b":scheme" => &mut scheme,
            b":authority" => &mut authority,
            b":path" => &mut path,
            n if n.first() == Some(&b':') => {
                return malformed(&mut send, &mut reader, &decoder, stream_id);
            }
            _ => {
                regular = true;
                if n.iter().any(u8::is_ascii_uppercase) {
                    return malformed(&mut send, &mut reader, &decoder, stream_id);
                }
                let (Ok(name), Ok(value)) = (
                    http::HeaderName::from_bytes(n),
                    http::HeaderValue::from_bytes(v),
                ) else {
                    return malformed(&mut send, &mut reader, &decoder, stream_id);
                };
                headers.append(name, value);
                continue;
            }
        };
        if regular || slot.is_some() {
            return malformed(&mut send, &mut reader, &decoder, stream_id);
        }
        *slot = Some(String::from_utf8_lossy(v).into_owned());
    }
    let Some(method) = method.and_then(|m| http::Method::from_bytes(m.as_bytes()).ok()) else {
        return malformed(&mut send, &mut reader, &decoder, stream_id);
    };
    if method == http::Method::CONNECT {
        let _ = reader.recv.stop(frame::code(frame::H3_REQUEST_CANCELLED));
        decoder.cancel_stream(stream_id);
        let resp = Response::builder()
            .status(http::StatusCode::METHOD_NOT_ALLOWED)
            .body(http_body_util::Empty::<Bytes>::new())
            .expect("static response");
        let _ = ResponseSender::new(send).send(resp).await;
        return;
    }
    let authority = authority.or_else(|| {
        headers
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned)
    });
    let (Some(scheme), Some(authority), Some(path)) = (scheme, authority, path) else {
        return malformed(&mut send, &mut reader, &decoder, stream_id);
    };
    if path.is_empty() {
        return malformed(&mut send, &mut reader, &decoder, stream_id);
    }
    // RFC 9114 §4.3.1: `:path` must start with '/' (or be "*" for OPTIONS). Constructing the URI
    // with `Uri::builder()` prevents authority smuggling via `:path = "@evil.example/x"`.
    let uri = if path == "*" {
        if method != http::Method::OPTIONS {
            return malformed(&mut send, &mut reader, &decoder, stream_id);
        }
        if !headers.contains_key(http::header::HOST)
            && let Ok(val) = http::HeaderValue::from_str(&authority)
        {
            headers.insert(http::header::HOST, val);
        }
        http::Uri::from_static("*")
    } else if path.starts_with('/') {
        let Ok(uri) = http::Uri::builder()
            .scheme(scheme.as_str())
            .authority(authority.as_str())
            .path_and_query(path.as_str())
            .build()
        else {
            return malformed(&mut send, &mut reader, &decoder, stream_id);
        };
        uri
    } else {
        return malformed(&mut send, &mut reader, &decoder, stream_id);
    };
    capture.with(|st| {
        if st.first.is_none() {
            st.first = Some((
                section
                    .fields
                    .iter()
                    .map(|(n, _)| String::from_utf8_lossy(n).into_owned())
                    .collect(),
                section.huffman,
            ));
        }
    });
    let mut req = Request::new(RecvBody::spawn(conn, reader, decoder, stream_id, None));
    *req.method_mut() = method;
    *req.uri_mut() = uri;
    *req.version_mut() = http::Version::HTTP_3;
    *req.headers_mut() = headers;
    let _ = tx.send(Ok((req, ResponseSender::new(send)))).await;
}

impl ServerConn {
    /// The next request; `None` once the connection is closed.
    pub async fn next_request(&mut self) -> Option<Incoming> {
        self.rx.recv().await
    }

    /// The client's connection-start capture: set once its SETTINGS and first request are
    /// seen, or 300 ms after accept with whatever arrived.
    pub fn capture(&self) -> watch::Receiver<Option<ClientH3Capture>> {
        self.capture.clone()
    }

    /// The underlying QUIC connection.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}

impl ResponseSender {
    fn new(send: SendStream) -> Self {
        Self { send: Some(send) }
    }

    /// Sends the response head, body and trailers, then finishes the stream.
    pub async fn send<B>(mut self, resp: Response<B>) -> Result<(), H3Error>
    where
        B: http_body::Body<Data = Bytes>,
        B::Error: std::fmt::Display,
    {
        let (parts, resp_body) = resp.into_parts();
        let mut fields = Vec::with_capacity(parts.headers.len() + 1);
        fields.push((
            b":status".to_vec(),
            parts.status.as_str().as_bytes().to_vec(),
        ));
        for (n, v) in &parts.headers {
            if !body::is_connection_specific(n.as_str(), v.as_bytes()) {
                fields.push((n.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()));
            }
        }
        let block = qpack::encode_fields(&fields, false);
        let send = self
            .send
            .as_mut()
            .expect("ResponseSender holds SendStream until finished or reset");
        send.write_all(&frame::frame(frame::HEADERS, &block))
            .await?;
        body::send_body(send, resp_body, false).await?;
        self.send
            .take()
            .expect("ResponseSender holds SendStream until finished or reset")
            .finish()?;
        Ok(())
    }

    /// Aborts the response with an HTTP/3 error code.
    pub fn reset(mut self, code: u64) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(frame::code(code));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_server_settings_never_enable_extended_connect() {
        let enables = default_server_settings().iter().any(|s| {
            matches!(s, SettingEntry::Known { id, value }
                if *id == spec::SETTINGS_ENABLE_CONNECT_PROTOCOL && *value != 0)
        });
        assert!(
            !enables,
            "kage's HTTP/3 server relays no WebSocket over Extended CONNECT (RFC 9220)"
        );
    }
}

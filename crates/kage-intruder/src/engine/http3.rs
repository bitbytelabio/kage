//! The HTTP3 engine: one QUIC connection per slot, one bidirectional stream per request.
//! Streams per connection are bounded by the server's stream credit (`open_bi` waits).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use kage_quic::h3::{self, RawStream, ResponseReader, SendRequest};
use tokio::task::JoinSet;

use super::{EngineCore, Job};
use crate::h2::translate::{H2Request, render_head_as, to_h2};
use kage_wire::http1::{MAX_RESPONSE, RawResponse, decode_body_checked};

pub(crate) async fn worker(core: Arc<EngineCore>) {
    tokio::select! {
        () = run(Arc::clone(&core)) => {}
        () = core.cancel.cancelled() => {}
    }
}

/// Dials QUIC and runs the HTTP/3 handshake; returns the sender and the connection id.
pub(crate) async fn open(core: &Arc<EngineCore>) -> Result<(SendRequest, String), String> {
    let conn = core
        .connect_quic()
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let (sender, driver) = tokio::time::timeout(
        core.cfg.timeout,
        h3::handshake(conn, &h3::ClientSpec::raw()),
    )
    .await
    .map_err(|_| "HTTP/3 handshake: timed out".to_owned())?
    .map_err(|e| format!("HTTP/3 handshake: {e}"))?;
    tokio::spawn(driver);
    let conn_id = (core.connections.fetch_add(1, Ordering::Relaxed) + 1).to_string();
    Ok((sender, conn_id))
}

/// Translates `job`; a request that can't be translated fails permanently.
pub(crate) fn translate(core: &Arc<EngineCore>, job: Job) -> Option<(Job, H2Request)> {
    match to_h2(&job.bytes, &core.cfg.endpoint, job.kettled) {
        Ok(r) => Some((job, r)),
        Err(e) => {
            core.fail_permanently(job, e);
            None
        }
    }
}

/// The HEADERS frame of a translated request (fields verbatim, literal QPACK).
pub(crate) fn headers_frame(req: &H2Request) -> Vec<u8> {
    h3::frame::frame(
        h3::frame::HEADERS,
        &kage_quic::qpack::encode_literal(&req.headers),
    )
}

/// Reads the response of a sent request and completes `job`; `true` when it was answered.
pub(crate) async fn complete(
    core: &Arc<EngineCore>,
    conn_id: &str,
    recv: ResponseReader,
    job: Job,
    sent: Instant,
) -> bool {
    match tokio::time::timeout(core.cfg.timeout, recv.read(MAX_RESPONSE)).await {
        Ok(Ok(r)) => {
            if r.truncated {
                core.fail_permanently(job, "Response too large - 10mb max".to_owned());
                return false;
            }
            let fields: Vec<(Vec<u8>, Vec<u8>)> = r
                .headers
                .into_iter()
                .map(|(n, v)| (n.into_bytes(), v.into_bytes()))
                .collect();
            let head = render_head_as(b"HTTP/3", r.status.to_string().as_bytes(), &fields);
            let (body, truncated, decoded) = decode_body_checked(&head, r.body, MAX_RESPONSE);
            core.finish(
                job,
                conn_id,
                sent,
                RawResponse {
                    head,
                    body,
                    truncated,
                    decoded,
                    close_after: false,
                    header_end_at: r.head_at,
                    body_end_at: r.end_at,
                },
            );
            true
        }
        Ok(Err(e)) => {
            core.retry_or_fail(job, e.to_string());
            false
        }
        Err(_) => {
            core.retry_or_fail(job, "response timed out".to_owned());
            false
        }
    }
}

async fn exchange(core: Arc<EngineCore>, conn_id: String, raw: RawStream, job: Job) -> bool {
    let Some((job, req)) = translate(&core, job) else {
        return false;
    };
    let RawStream { mut send, recv } = raw;
    let mut out = headers_frame(&req);
    if !req.body.is_empty() {
        out.extend_from_slice(&h3::frame::header(h3::frame::DATA, req.body.len()));
        out.extend_from_slice(&req.body);
    }
    let write = async {
        send.write_all(&out).await.map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())
    };
    match tokio::time::timeout(core.cfg.timeout, write).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = send.reset(h3::frame::code(h3::frame::H3_REQUEST_CANCELLED));
            core.retry_or_fail(job, format!("write: {e}"));
            return false;
        }
        Err(_) => {
            // Reset before dropping SendStream so quinn does not emit a truncated-DATA FIN
            // (which would trigger connection-level H3_FRAME_ERROR).
            let _ = send.reset(h3::frame::code(h3::frame::H3_REQUEST_CANCELLED));
            core.retry_or_fail(job, "write timed out".to_owned());
            return false;
        }
    }
    core.sent.fetch_add(1, Ordering::Relaxed);
    complete(&core, &conn_id, recv, job, Instant::now()).await
}

async fn run(core: Arc<EngineCore>) {
    let mut failures: u32 = 0;
    let per_conn = core.cfg.requests_per_connection;
    loop {
        let Some(job) = core.next_job().await else {
            return;
        };
        let (sender, conn_id) = match open(&core).await {
            Ok(c) => c,
            Err(e) => {
                core.retry_or_fail(job, e);
                failures += 1;
                tokio::time::sleep(Duration::from_millis(200 << failures.min(7))).await;
                continue;
            }
        };
        let mut held = Some(job);
        let mut tasks = JoinSet::new();
        let mut answered = 0usize;
        let mut opened = 0;
        while opened < per_conn {
            while let Some(done) = tasks.try_join_next() {
                if done.unwrap_or(false) {
                    answered += 1;
                }
            }
            let job = match held.take() {
                Some(job) => job,
                None => match core.next_job().await {
                    Some(job) => job,
                    None => return,
                },
            };
            if sender.is_closed() {
                if opened > 0 {
                    core.requeue(job);
                } else {
                    core.retry_or_fail(job, "connection closed".to_owned());
                }
                break;
            }
            let raw = match tokio::time::timeout(core.cfg.timeout, sender.open_raw()).await {
                Ok(Ok(raw)) => raw,
                Ok(Err(e)) => {
                    core.retry_or_fail(job, format!("open stream: {e}"));
                    break;
                }
                Err(_) => {
                    core.retry_or_fail(job, "no stream credit from the server".to_owned());
                    break;
                }
            };
            opened += 1;
            tasks.spawn(exchange(Arc::clone(&core), conn_id.clone(), raw, job));
        }
        while let Some(done) = tasks.join_next().await {
            if done.unwrap_or(false) {
                answered += 1;
            }
        }
        if answered > 0 {
            failures = 0;
        } else {
            failures += 1;
            tokio::time::sleep(Duration::from_millis(200 << failures.min(7))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::{RunConfig, TableRow, run};

    async fn run_script(script: &str, port: u16) -> (Vec<TableRow>, Vec<String>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l = Arc::clone(&lines);
        let cfg = RunConfig {
            script: script.to_owned(),
            request: b"GET /race HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            endpoint: format!("https://127.0.0.1:{port}"),
            log: Some(Arc::new(move |line: &str| {
                l.lock().expect("log lock").push(line.to_owned());
            })),
            ..RunConfig::default()
        };
        let rt = tokio::runtime::Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .expect("script thread")
            .expect("run");
        assert_eq!(out.script_error, None);
        let lines = lines.lock().expect("log lock").clone();
        (out.rows, lines)
    }

    fn origin() -> u16 {
        kage_quic::testing::spawn_origin(|req| {
            http::Response::builder()
                .status(200)
                .header("x-path", req.uri.path())
                .body(bytes::Bytes::from_static(b"h3"))
                .expect("response")
        })
        .port()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http3_engine_sends_every_request() {
        let script = r#"
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 2, engine: "http3" });
    for i in 0..5 { engine.queue(target.req); }
}
fn handle_response(req, interesting) { table.add(req); }
"#;
        let (rows, _) = run_script(script, origin()).await;
        assert_eq!(rows.len(), 5);
        assert!(
            rows.iter().all(|r| r.status == 200 && r.error.is_none()),
            "{rows:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http3_single_packet_releases_in_one_datagram() {
        let script = r#"
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, engine: "http3" });
    for i in 0..10 { engine.queue(target.req, (), #{ gate: "race1" }); }
    engine.open_gate("race1");
}
fn handle_response(req, interesting) { table.add(req); }
"#;
        let (rows, lines) = run_script(script, origin()).await;
        assert_eq!(rows.len(), 10);
        assert!(rows.iter().all(|r| r.status == 200), "{rows:?}");
        let line = lines
            .iter()
            .find(|l| l.starts_with("HTTP/3 single-packet:"))
            .unwrap_or_else(|| panic!("no single-packet log line: {lines:?}"));
        let datagrams: u64 = line
            .split_whitespace()
            .rev()
            .nth(2)
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("unparsable line {line}"));
        assert!(line.contains(" 10 final frames"), "{line}");
        assert_eq!(datagrams, 1, "{line}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http3_needs_https() {
        let script = r#"
fn queue_requests(target, wordlists) {
    request_engine(#{ endpoint: "http://127.0.0.1:1", engine: "http3" });
}
fn handle_response(req, interesting) {}
"#;
        let cfg = RunConfig {
            script: script.to_owned(),
            request: b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            endpoint: "http://127.0.0.1:1".to_owned(),
            ..RunConfig::default()
        };
        let rt = tokio::runtime::Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .expect("script thread")
            .expect("run");
        let err = out.script_error.expect("http3 over http fails");
        assert!(err.contains("http3 needs an https endpoint"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http3_single_packet_delayed_groups_do_not_inflate_early_ttfb() {
        let script = r#"
fn queue_requests(target, wordlists) {
    let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, engine: "http3" });
    engine.queue(target.req, (), #{ gate: "g", label: "early", delay: 0 });
    engine.queue(target.req, (), #{ gate: "g", label: "late", delay: 350 });
    engine.open_gate("g");
}
fn handle_response(req, interesting) { table.add(req); }
"#;
        let (rows, _) = run_script(script, origin()).await;
        assert_eq!(rows.len(), 2);
        let early = rows.iter().find(|r| r.label == "early").expect("early row");
        let late = rows.iter().find(|r| r.label == "late").expect("late row");
        assert_eq!(early.status, 200);
        assert_eq!(late.status, 200);
        assert!(
            early.ttfb_us < 200_000,
            "early group ttfb ({}us) was inflated by late group's 350ms delay",
            early.ttfb_us
        );
    }
}

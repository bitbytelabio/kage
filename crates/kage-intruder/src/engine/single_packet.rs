//! The single-packet attack: every gated HTTP/2 request goes out except its final frame, then
//! all final frames leave in one write.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::http2::{FinalFrame, H2Conn};
use super::{EngineCore, Job, lock};
use crate::h2::translate::to_h2;
use kage_http::hpack;
use kage_wire::frame;

/// Sends `jobs` as one batch on a dedicated connection.
pub(crate) async fn run_batch(core: Arc<EngineCore>, jobs: Vec<Job>) {
    tokio::select! {
        () = run(Arc::clone(&core), jobs) => {}
        () = core.cancel.cancelled() => {}
    }
}

fn fail_all(core: &Arc<EngineCore>, jobs: Vec<Job>, err: &str) {
    for job in jobs {
        core.retry_or_fail(job, err.to_owned());
    }
}

async fn run(core: Arc<EngineCore>, mut jobs: Vec<Job>) {
    if !core.acquire_batch_slots(&mut jobs).await {
        return fail_all(&core, jobs, "cancelled");
    }
    if jobs.is_empty() {
        return;
    }
    let conn = match H2Conn::open(&core).await {
        Ok(c) => c,
        Err(e) => return fail_all(&core, jobs, &e),
    };
    run_on_conn(core, conn, jobs).await;
}

async fn run_on_conn(core: Arc<EngineCore>, conn: H2Conn, mut jobs: Vec<Job>) {
    let shared = &conn.shared;
    let mut seen = shared.settings_seen.subscribe();
    let _ = tokio::time::timeout(core.cfg.timeout, seen.wait_for(|s| *s)).await;
    let (max_concurrent, max_frame, closed, goaway, (mut conn_window, stream_window)) = {
        let st = lock(&shared.state);
        (
            st.max_concurrent,
            st.max_frame,
            st.closed,
            st.goaway,
            st.send_windows(),
        )
    };
    if closed || goaway {
        let err = if closed {
            "connection closed"
        } else {
            "server sent GOAWAY"
        };
        return fail_all(&core, jobs, err);
    }
    if jobs.len() > max_concurrent {
        let err = format!("gate exceeds server SETTINGS_MAX_CONCURRENT_STREAMS ({max_concurrent})");
        for job in jobs.split_off(max_concurrent) {
            core.fail_permanently(job, err.clone());
        }
    }

    // Phase 1: everything but each request's final frame, in one write.
    let mut phase1 = Vec::new();
    let mut finals: BTreeMap<u64, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
    let mut id: u32 = 1;
    let mut pending = jobs.into_iter();
    while let Some(job) = pending.next() {
        let req = match to_h2(&job.bytes, &core.cfg.endpoint, job.kettled) {
            Ok(r) => r,
            Err(e) => {
                core.fail_permanently(job, e);
                continue;
            }
        };
        // Phase 1 and 2 bypass flow control, so every body must fit the windows up front.
        let need = req.body.len() as i64;
        if need > stream_window.min(conn_window) {
            let err = format!(
                "gated request body ({need} bytes) exceeds the server's flow-control window"
            );
            core.fail_permanently(job, err);
            continue;
        }
        let delay_ms = job.delay_ms;
        if !shared.register(id, job, req.body.len(), FinalFrame::Held) {
            // The connection is going away: the batch's other jobs go back to the queue too
            // (dropping them would leave the run waiting on them forever).
            for rest in pending.by_ref() {
                core.requeue(rest);
            }
            break;
        }
        conn_window -= need;
        phase1.extend(frame::headers(
            id,
            &hpack::encode(&req.headers),
            false,
            max_frame,
        ));
        let held = match req.body.len() {
            0 => 0,
            n if core.cfg.fat_packet => (n - 1) % max_frame + 1,
            _ => 1,
        };
        let (early, last) = req.body.split_at(req.body.len() - held);
        for chunk in early.chunks(max_frame) {
            phase1.extend(frame::data(id, chunk, false));
        }
        finals
            .entry(delay_ms)
            .or_default()
            .push((id, frame::data(id, last, true)));
        id += 2;
    }
    if finals.is_empty() {
        return;
    }
    if let Err(e) = shared.write(&phase1).await {
        shared.fail_all(&format!("write: {e}"));
        return;
    }

    if core.cfg.warm_local_connection {
        let mut acked = std::pin::pin!(shared.ping_ack.notified());
        acked.as_mut().enable();
        if let Err(e) = shared.write(&frame::ping(*b"kageping", false)).await {
            shared.fail_all(&format!("write: {e}"));
            return;
        }
        if tokio::time::timeout(core.cfg.timeout, acked).await.is_err() {
            core.log.line("PING warm-up timed out; sending anyway");
        }
    }

    // Phase 2: the final frames, one write per delay group.
    let start = Instant::now();
    for (delay, group) in finals {
        if delay > 0 {
            tokio::time::sleep_until((start + Duration::from_millis(delay)).into()).await;
        }
        let bytes: Vec<u8> = group.iter().flat_map(|(_, f)| f.iter().copied()).collect();
        if let Err(e) = shared.write(&bytes).await {
            shared.fail_all(&format!("write: {e}"));
            return;
        }
        let sent = Instant::now();
        for (id, _) in group {
            core.sent.fetch_add(1, Ordering::Relaxed);
            shared.mark_sent(id, sent);
        }
    }
    shared.wait_until(|st| st.in_flight() == 0).await;
    // Streams registered while the connection was closing are still here.
    shared.fail_all("connection closed");
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::{RunConfig, run};
    use kage_http::hpack;
    use kage_wire::frame::{self, Frame};

    /// What one server `read()` held: whether the PING ACK had been written before it, and the
    /// (stream, payload length) of every END_STREAM frame completed in it.
    type ReadLog = Vec<(bool, Vec<(u32, usize)>)>;

    /// When the test server answers a stream.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Answer {
        /// On its END_STREAM frame.
        AtEnd,
        /// On its HEADERS frame, followed by RST_STREAM(NO_ERROR), as hyper/h2 does.
        EarlyThenReset,
    }

    struct Logged {
        endpoint: String,
        reads: Arc<Mutex<ReadLog>>,
        /// Request HEADERS frames received, retries included.
        requests: Arc<AtomicUsize>,
    }

    async fn h2c_logging_server(answer: Answer) -> Logged {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let log = Arc::new(Mutex::new(ReadLog::new()));
        let requests = Arc::new(AtomicUsize::new(0));
        let l = Arc::clone(&log);
        let r = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                let l = Arc::clone(&l);
                let r = Arc::clone(&r);
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if tcp.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    let hello = frame::settings(&[(frame::SETTINGS_MAX_CONCURRENT_STREAMS, 100)]);
                    if tcp.write_all(&hello).await.is_err() {
                        return;
                    }
                    let mut buf = Vec::new();
                    let mut chunk = vec![0u8; 64 * 1024];
                    let mut ping_acked = false;
                    loop {
                        let n = match tcp.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        let acked_before = ping_acked;
                        let mut ended = Vec::new();
                        let mut out = Vec::new();
                        while let Some(Frame {
                            kind,
                            flags,
                            stream,
                            payload,
                            ..
                        }) = frame::parse(&mut buf).expect("padding")
                        {
                            match kind {
                                frame::SETTINGS if flags & frame::ACK == 0 => {
                                    out.extend(frame::settings_ack())
                                }
                                frame::PING if flags & frame::ACK == 0 => {
                                    let p: [u8; 8] =
                                        payload.as_slice().try_into().expect("8-byte PING");
                                    out.extend(frame::ping(p, true));
                                    ping_acked = true;
                                }
                                frame::HEADERS | frame::DATA => {
                                    let block = hpack::encode(&[(b":status", b"200")]);
                                    if kind == frame::HEADERS {
                                        r.fetch_add(1, Ordering::SeqCst);
                                        if answer == Answer::EarlyThenReset {
                                            out.extend(frame::headers(
                                                stream, &block, true, 16_384,
                                            ));
                                            out.extend(frame::rst_stream(stream, 0));
                                        }
                                    }
                                    if flags & frame::END_STREAM != 0 {
                                        ended.push((stream, payload.len()));
                                        if answer == Answer::AtEnd {
                                            out.extend(frame::headers(
                                                stream, &block, true, 16_384,
                                            ));
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        if !ended.is_empty() {
                            l.lock().unwrap().push((acked_before, ended));
                        }
                        if tcp.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Logged {
            endpoint: format!("http://{addr}"),
            reads: log,
            requests,
        }
    }

    /// Twenty copies behind one gate; the engine may retry.
    const GATED: &str = r#"
        fn queue_requests(target, wordlists) {
            let engine = request_engine(#{ endpoint: target.endpoint, concurrent_connections: 1, engine: "http2" });
            for i in 0..20 { engine.queue(target.req, (), #{ gate: "g" }); }
            engine.open_gate("g");
        }
        fn handle_response(req, interesting) { table.add(req); }
    "#;

    async fn race(request: &str) -> (Vec<crate::TableRow>, ReadLog) {
        let (rows, reads, _) = race_with(request, Answer::AtEnd).await;
        (rows, reads)
    }

    async fn race_with(request: &str, answer: Answer) -> (Vec<crate::TableRow>, ReadLog, usize) {
        let server = h2c_logging_server(answer).await;
        let cfg = RunConfig {
            script: GATED.to_owned(),
            request: request.as_bytes().to_vec(),
            endpoint: server.endpoint,
            ..RunConfig::default()
        };
        let rt = tokio::runtime::Handle::current();
        let out = tokio::task::spawn_blocking(move || run(cfg, rt))
            .await
            .expect("script thread")
            .expect("run");
        assert_eq!(out.script_error, None);
        let reads = server.reads.lock().unwrap().clone();
        (out.rows, reads, server.requests.load(Ordering::SeqCst))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn early_answer_then_reset_keeps_response() {
        let (rows, _, requests) =
            race_with("GET / HTTP/1.1\r\nHost: t\r\n\r\n", Answer::EarlyThenReset).await;
        assert_eq!(rows.len(), 20);
        assert!(
            rows.iter().all(|r| r.status == 200 && r.error.is_none()),
            "{rows:?}"
        );
        assert_eq!(requests, 20, "no request may be sent twice");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bodies_beyond_flow_control_window_fail_without_retry() {
        let body = "a".repeat(20_000);
        let req = format!("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 20000\r\n\r\n{body}");
        let (rows, _, requests) = race_with(&req, Answer::AtEnd).await;
        assert_eq!(rows.len(), 20);
        // The default 65535-byte connection window fits three 20000-byte bodies.
        let ok = rows.iter().filter(|r| r.status == 200).count();
        assert_eq!(ok, 3, "{rows:?}");
        assert!(rows.iter().filter(|r| r.status != 200).all(|r| {
            r.error
                .as_deref()
                .is_some_and(|e| e.contains("flow-control window"))
        }));
        assert_eq!(requests, 3, "requests that don't fit are never sent");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gated_gets_end_in_one_read_after_ping() {
        let (rows, reads) = race("GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert_eq!(rows.len(), 20);
        assert!(rows.iter().all(|r| r.status == 200), "{rows:?}");
        assert_eq!(
            reads.len(),
            1,
            "END_STREAM frames spread over reads: {reads:?}"
        );
        let (acked_before, ended) = &reads[0];
        assert!(
            acked_before,
            "final frames arrived before the PING ACK was written"
        );
        assert_eq!(ended.len(), 20);
        assert!(ended.iter().all(|&(_, len)| len == 0), "{ended:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gated_posts_hold_one_body_byte() {
        let (rows, reads) =
            race("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\nhello").await;
        assert_eq!(rows.len(), 20);
        assert!(rows.iter().all(|r| r.status == 200), "{rows:?}");
        assert_eq!(
            reads.len(),
            1,
            "END_STREAM frames spread over reads: {reads:?}"
        );
        assert!(
            reads[0].0,
            "final frames arrived before the PING ACK was written"
        );
        assert_eq!(reads[0].1.len(), 20);
        assert!(
            reads[0].1.iter().all(|&(_, len)| len == 1),
            "{:?}",
            reads[0].1
        );
    }

    #[tokio::test]
    async fn goaway_prevents_transmitting_unregistered_frames() {
        use std::sync::atomic::Ordering;

        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let saw_req_frames = Arc::new(AtomicUsize::new(0));
        let saw = Arc::clone(&saw_req_frames);
        let srv = tokio::spawn(async move {
            let mut preface = [0u8; 24];
            if server.read_exact(&mut preface).await.is_err() {
                return;
            }
            // Send SETTINGS followed immediately by GOAWAY(last_stream_id=0, error_code=0).
            let mut init = frame::settings(&[(frame::SETTINGS_MAX_CONCURRENT_STREAMS, 100)]);
            init.extend([
                0,
                0,
                8,
                frame::GOAWAY,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ]);
            if server.write_all(&init).await.is_err() {
                return;
            }
            let mut buf = Vec::new();
            let mut chunk = vec![0u8; 16 * 1024];
            loop {
                let n = match server.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                while let Some(f) = frame::parse(&mut buf).expect("padding") {
                    if matches!(f.kind, frame::HEADERS | frame::DATA) {
                        saw.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });

        let mut opts = rhai::Map::new();
        opts.insert("endpoint".into(), "http://127.0.0.1:80".into());
        opts.insert("engine".into(), "http2".into());
        let cfg = super::super::EngineConfig::from_map(&opts, 0).expect("cfg");
        let (events, rx) = std::sync::mpsc::channel();
        let core = Arc::new(
            super::super::EngineCore::new(
                cfg,
                events,
                tokio::runtime::Handle::current(),
                crate::log::Log(None),
                None,
                None,
                super::super::RunHooks::default(),
            )
            .expect("core"),
        );
        let conn = super::H2Conn::from_io(&core, Box::new(client))
            .await
            .expect("from_io");

        let gate = Arc::new(crate::gate::Gate::new());
        let mk_job = || super::super::Job {
            record: Arc::default(),
            bytes: Arc::from(
                &b"POST /pay HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\n\r\nbody"[..],
            ),
            callback: super::super::Callback::Sync(Arc::default()),
            gate: Some(Arc::clone(&gate)),
            gate_reached: false,
            pause_before: 0,
            pause_time_ms: 0,
            pause_markers: Vec::new(),
            delay_ms: 0,
            attempts: 0,
            head_request: false,
            kettled: false,
            slot: None,
        };
        let jobs = vec![mk_job(), mk_job(), mk_job()];
        super::run_on_conn(Arc::clone(&core), conn, jobs).await;
        let _ = srv.await;

        assert_eq!(core.sent.load(Ordering::SeqCst), 0);
        assert_eq!(
            saw_req_frames.load(Ordering::SeqCst),
            0,
            "unregistered/failed gated jobs must never transmit HEADERS or DATA frames"
        );
        let mut failed = 0;
        while let Ok(ev) = rx.try_recv() {
            if let super::super::Event::Completed { record, .. } = ev {
                assert!(super::lock(&record).error.is_some());
                failed += 1;
            }
        }
        assert_eq!(failed, 3);
    }

    #[tokio::test]
    async fn mid_loop_register_failure_writes_no_unregistered_frames() {
        use std::sync::atomic::Ordering;

        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let saw_req_frames = Arc::new(AtomicUsize::new(0));
        let saw = Arc::clone(&saw_req_frames);
        let srv = tokio::spawn(async move {
            let mut preface = [0u8; 24];
            if server.read_exact(&mut preface).await.is_err() {
                return;
            }
            // Send SETTINGS only so initial check passes; all jobs fail flow-control window ->
            // finals.is_empty() returns early without writing any request or PING frames.
            let init = frame::settings(&[
                (frame::SETTINGS_MAX_CONCURRENT_STREAMS, 100),
                (frame::SETTINGS_INITIAL_WINDOW_SIZE, 2),
            ]);
            if server.write_all(&init).await.is_err() {
                return;
            }
            let mut buf = Vec::new();
            let mut chunk = vec![0u8; 16 * 1024];
            loop {
                let n = match server.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                while let Some(f) = frame::parse(&mut buf).expect("padding") {
                    if matches!(f.kind, frame::HEADERS | frame::DATA | frame::PING) {
                        saw.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });

        let mut opts = rhai::Map::new();
        opts.insert("endpoint".into(), "http://127.0.0.1:80".into());
        opts.insert("engine".into(), "http2".into());
        let cfg = super::super::EngineConfig::from_map(&opts, 0).expect("cfg");
        let (events, rx) = std::sync::mpsc::channel();
        let core = Arc::new(
            super::super::EngineCore::new(
                cfg,
                events,
                tokio::runtime::Handle::current(),
                crate::log::Log(None),
                None,
                None,
                super::super::RunHooks::default(),
            )
            .expect("core"),
        );
        let conn = super::H2Conn::from_io(&core, Box::new(client))
            .await
            .expect("from_io");

        let gate = Arc::new(crate::gate::Gate::new());
        let job = super::super::Job {
            record: Arc::default(),
            bytes: Arc::from(
                &b"POST /pay HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\nhello"[..],
            ),
            callback: super::super::Callback::Sync(Arc::default()),
            gate: Some(Arc::clone(&gate)),
            gate_reached: false,
            pause_before: 0,
            pause_time_ms: 0,
            pause_markers: Vec::new(),
            delay_ms: 0,
            attempts: 0,
            head_request: false,
            kettled: false,
            slot: None,
        };
        super::run_on_conn(Arc::clone(&core), conn, vec![job]).await;
        let _ = srv.await;

        assert_eq!(core.sent.load(Ordering::SeqCst), 0);
        assert_eq!(saw_req_frames.load(Ordering::SeqCst), 0);
        let ev = rx.try_recv().expect("failed job event");
        match ev {
            super::super::Event::Completed { record, .. } => {
                assert!(
                    super::lock(&record)
                        .error
                        .as_deref()
                        .unwrap()
                        .contains("flow-control")
                );
            }
            _ => panic!("expected Completed"),
        }
    }
}

//! The HTTP/3 single-packet attack: every gated request is sent except its last body byte (or
//! its stream FIN), then all final pieces are written in one synchronous pass so quinn packs
//! them into as few datagrams as possible.
//!
//! The batch owns its connection on a dedicated current-thread runtime: while the final pass
//! runs no `.await` yields, so quinn's endpoint driver cannot transmit between the writes.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::FutureExt as _;
use kage_quic::h3;
use tokio::sync::oneshot;

use super::http3::{complete, headers_frame, open, translate};
use super::{EngineCore, Job};

/// How long the first pass gets to be sent and acknowledged before the final pass.
const SETTLE: Duration = Duration::from_millis(100);

/// Sends `jobs` as one batch on a dedicated connection and thread.
pub(crate) async fn run_batch(core: Arc<EngineCore>, jobs: Vec<Job>) {
    let (tx, rx) = oneshot::channel();
    let c = Arc::clone(&core);
    let spawned = std::thread::Builder::new()
        .name("kage-h3-single-packet".to_owned())
        .spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(async {
                    tokio::select! {
                        () = run(Arc::clone(&c), jobs) => {}
                        () = c.cancel.cancelled() => {}
                    }
                }),
                Err(e) => fail_all(&c, jobs, &format!("runtime: {e}")),
            }
            let _ = tx.send(());
        });
    if let Err(e) = spawned {
        core.log.line(&format!("HTTP/3 single-packet thread: {e}"));
        return;
    }
    let _ = rx.await;
}

fn fail_all(core: &Arc<EngineCore>, jobs: Vec<Job>, err: &str) {
    for job in jobs {
        core.retry_or_fail(job, err.to_owned());
    }
}

struct Pending {
    job: Job,
    send: kage_quic::quinn::SendStream,
    recv: h3::ResponseReader,
    last: Option<u8>,
}

async fn run(core: Arc<EngineCore>, jobs: Vec<Job>) {
    let (sender, conn_id) = match open(&core).await {
        Ok(c) => c,
        Err(e) => return fail_all(&core, jobs, &e),
    };
    // Phase 1: HEADERS and all DATA but the last byte; bodyless requests hold their FIN.
    let mut groups: BTreeMap<u64, Vec<Pending>> = BTreeMap::new();
    for job in jobs {
        let Some((job, req)) = translate(&core, job) else {
            continue;
        };
        let raw = match tokio::time::timeout(core.cfg.timeout, sender.open_raw()).await {
            Ok(Ok(raw)) => raw,
            Ok(Err(e)) => {
                core.retry_or_fail(job, format!("open stream: {e}"));
                continue;
            }
            Err(_) => {
                let mut job = job;
                job.attempts = u32::MAX;
                core.retry_or_fail(job, "gate exceeds the server's stream credit".to_owned());
                continue;
            }
        };
        let h3::RawStream { mut send, recv } = raw;
        let mut out = headers_frame(&req);
        let last = req.body.last().copied();
        if let Some((_, early)) = req.body.split_last() {
            out.extend_from_slice(&h3::frame::header(h3::frame::DATA, req.body.len()));
            out.extend_from_slice(early);
        }
        if let Err(e) = send.write_all(&out).await {
            core.retry_or_fail(job, format!("write: {e}"));
            continue;
        }
        groups.entry(job.delay_ms).or_default().push(Pending {
            job,
            send,
            recv,
            last,
        });
    }
    tokio::time::sleep(SETTLE).await;

    // Phase 2: per delay group, every final piece in one synchronous pass.
    let conn = sender.connection().clone();
    let mut readers = Vec::new();
    let start = Instant::now();
    for (delay, group) in groups {
        if delay > 0 {
            tokio::time::sleep_until((start + Duration::from_millis(delay)).into()).await;
        }
        let before = conn.stats().udp_tx.datagrams;
        let count = group.len();
        let mut sent_ok = Vec::with_capacity(count);
        for mut p in group {
            if let Some(b) = p.last {
                match p.send.write_chunk(Bytes::copy_from_slice(&[b])).now_or_never() {
                    Some(Ok(())) => {}
                    Some(Err(e)) => {
                        core.retry_or_fail(p.job, format!("write: {e}"));
                        continue;
                    }
                    None => {
                        core.retry_or_fail(
                            p.job,
                            "flow control blocked the final frame".to_owned(),
                        );
                        continue;
                    }
                }
            }
            if let Err(e) = p.send.finish() {
                core.retry_or_fail(p.job, format!("finish: {e}"));
                continue;
            }
            sent_ok.push(p);
        }
        let sent = Instant::now();
        // Let the endpoint driver flush, then report how many datagrams carried the pass.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        let datagrams = conn.stats().udp_tx.datagrams - before;
        core.log.line(&format!(
            "HTTP/3 single-packet: {} final frames left in {datagrams} UDP datagram(s)",
            sent_ok.len()
        ));
        for p in sent_ok {
            core.sent.fetch_add(1, Ordering::Relaxed);
            readers.push((p.job, p.recv, sent));
        }
    }
    let core_ref = &core;
    let conn_id = &conn_id;
    futures_util::future::join_all(
        readers
            .into_iter()
            .map(|(job, recv, sent)| complete(core_ref, conn_id, recv, job, sent)),
    )
    .await;
    drop(sender);
}

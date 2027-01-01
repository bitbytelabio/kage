//! The gRPC services: the frozen `kage.v0.Bootstrap` and the versioned `kage.v1.Kage`.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kage_proxy::BodySide;
use kage_rpc::v0::{HelloReq, HelloResp, ShutdownReq, ShutdownResp, bootstrap_server::Bootstrap};
use kage_rpc::v1::{
    BlobRef, BlobReq, CallReq, CallResp, Chunk, CloseResp, Empty, Event, ExecEvent, ExecReq,
    KageError, OpenSessionReq, RefReq, RefResp, Session as RpcSession, SessionList, SessionRef,
    StatusResp, WatchReq, exec_event, kage_server::Kage,
};
use kage_rpc::{MAX_CHUNK, RpcError, exit};
use kage_script::engine::{
    DEFAULT_MAX_OPS, DEFAULT_TIMEOUT, ExecOptions, MAX_OPS_CEILING, TIMEOUT_CEILING,
};
use kage_script::{CallError, Effect};
use kage_view::{Handle, Kind};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::daemon::{Cx, Daemon};
use crate::events::BusEvent;
use crate::sessions::OpenReq;
use crate::util::now;

/// Exec results above this many bytes are spilled to `kage://out/<n>`.
const MAX_EXEC_RESULT: usize = 16 * 1024;

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

#[derive(Clone)]
pub(crate) struct Service {
    d: Arc<Daemon>,
}

impl Service {
    pub(crate) fn new(d: Arc<Daemon>) -> Self {
        Self { d }
    }
}

pub(crate) fn call_status(e: CallError) -> Status {
    RpcError {
        code: e.code,
        message: e.message,
        hint: e.hint,
        exit: e.exit,
    }
    .to_status()
}

fn kage_error(e: CallError) -> KageError {
    KageError {
        code: e.code,
        message: e.message,
        hint: e.hint,
        exit: u32::from(e.exit),
    }
}

tokio::task_local! {
    /// The idempotency key of the running call.
    static KEY: Arc<IdemKey>;
}

/// Answers retries of the running call with `result` from now on. For a call that has done what
/// must not happen twice and only waits; the result it ends with replaces this one.
pub(crate) fn keep_for_retries(result: &Value) {
    let _ = KEY.try_with(|key| {
        let mut stored = result.clone();
        key.d.mask_value(&key.s, &mut stored);
        key.put(&stored.to_string());
    });
}

/// Where the result of an idempotent call is kept.
struct IdemKey {
    d: Arc<Daemon>,
    s: Arc<crate::sessions::Session>,
    key: String,
    func: String,
    /// The hash of the arguments.
    args: String,
}

impl IdemKey {
    /// `masked` holds no vault value: it outlives the reveal setting.
    fn put(&self, masked: &str) {
        self.d
            .state
            .idem_put(&self.s.id, &self.key, &self.func, &self.args, masked);
    }
}

/// Stores a large exec result and returns its stand-in.
/// Spilled files outlive `vault.reveal=always` and are readable by ancestor sessions, so
/// spilled JSON is always masked before hitting disk (matching the idempotency cache).
fn spill(d: &Daemon, s: &crate::sessions::Session, v: &Value) -> Value {
    let text = serde_json::to_string_pretty(v).unwrap_or_default();
    if text.len() <= MAX_EXEC_RESULT {
        return v.clone();
    }
    let mut stored = v.clone();
    d.mask_value(s, &mut stored);
    let text = serde_json::to_string_pretty(&stored).unwrap_or_default();
    let dir = d.paths.dir.join("out");
    let _ = kage_rpc::paths::create_dir_0700(&dir);
    // The owner, then its ancestors at spill time: a parent keeps access after the child
    // closes. Claimed with create_new, so two spills never share an id.
    let mut owners = vec![s.id.clone()];
    owners.extend(d.sessions.ancestors(&s.id));
    let mut claimed = None;
    for _ in 0..16 {
        let seq = d.out_seq.fetch_add(1, Ordering::Relaxed).rem_euclid(1000);
        let salt = i64::try_from(getrandom::u64().unwrap_or(0) % 1000).unwrap_or(0);
        let n = now()
            .saturating_mul(1_000_000)
            .saturating_add(seq * 1000)
            .saturating_add(salt);
        let created = {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(format!("{n}.owner")))
                .and_then(|mut f| f.write_all(owners.join("\n").as_bytes()))
        };
        if created.is_ok() {
            claimed = Some(n);
            break;
        }
    }
    let Some(n) = claimed else {
        return json!({"truncated": true, "bytes": text.len(), "preview": text.chars().take(2048).collect::<String>(), "hint": "the result could not be stored; narrow the script's output"});
    };
    let _ = kage_rpc::paths::write_atomic_0600(&dir.join(format!("{n}.json")), text.as_bytes());
    let preview: String = text.chars().take(2048).collect();
    json!({
        "truncated": true,
        "out": Handle::new(Kind::Output, n.to_string()).to_string(),
        "bytes": text.len(),
        "preview": preview,
        "hint": format!("kage show kage://out/{n} --range 2048:"),
    })
}

#[tonic::async_trait]
impl Bootstrap for Service {
    async fn hello(&self, _r: Request<HelloReq>) -> Result<Response<HelloResp>, Status> {
        Ok(Response::new(self.d.hello()))
    }

    async fn shutdown(&self, r: Request<ShutdownReq>) -> Result<Response<ShutdownResp>, Status> {
        let r = r.into_inner();
        let work = self.d.active_work();
        if !r.force && !work.is_empty() {
            return Ok(Response::new(ShutdownResp {
                accepted: false,
                active_work: work,
            }));
        }
        self.d.events.emit(
            "daemon-exit",
            "",
            &format!(
                "shutdown reason={}",
                if r.reason.is_empty() {
                    "request"
                } else {
                    &r.reason
                }
            ),
            json!({"reason": r.reason}),
        );
        let token = self.d.shutdown.clone();
        tokio::spawn(async move {
            // Let this response reach the client first.
            tokio::time::sleep(Duration::from_millis(50)).await;
            token.cancel();
        });
        Ok(Response::new(ShutdownResp {
            accepted: true,
            active_work: work,
        }))
    }
}

#[tonic::async_trait]
impl Kage for Service {
    async fn open_session(
        &self,
        r: Request<OpenSessionReq>,
    ) -> Result<Response<RpcSession>, Status> {
        let r = r.into_inner();
        let (s, created) = self
            .d
            .sessions
            .open(OpenReq {
                key: r.key,
                parent: r.parent,
                name: r.name,
                scope: r.scope,
                ro: r.ro,
                reuse: r.reuse,
            })
            .map_err(|e| RpcError::new("usage", e, exit::USAGE).to_status())?;
        if created {
            // A failed record leaves a missing row, which budget_spend refuses.
            if let Err(e) = crate::fns::http::budget_record(&self.d, &s) {
                tracing::warn!(
                    "[kaged] session {} budget not recorded: {}",
                    s.handle(),
                    e.message
                );
            }
            self.d.events.emit(
                "session",
                &s.id,
                &format!("{} opened key={} tag={}", s.handle(), s.key, s.tag),
                json!({"handle": s.handle(), "tag": s.tag, "parent": s.parent}),
            );
        }
        Ok(Response::new(s.to_rpc(created)))
    }

    async fn close_session(&self, r: Request<SessionRef>) -> Result<Response<CloseResp>, Status> {
        let r = r.into_inner();
        let closed = match self.d.sessions.close(&r.session) {
            Some(s) => {
                self.d.close_session(&s);
                self.d.events.emit(
                    "session",
                    &s.id,
                    &format!("{} closed", s.handle()),
                    json!({"handle": s.handle()}),
                );
                true
            }
            None => false,
        };
        Ok(Response::new(CloseResp { closed }))
    }

    async fn list_sessions(&self, _r: Request<Empty>) -> Result<Response<SessionList>, Status> {
        Ok(Response::new(SessionList {
            sessions: self
                .d
                .sessions
                .live()
                .iter()
                .map(|s| s.to_rpc(false))
                .collect(),
        }))
    }

    async fn call(&self, r: Request<CallReq>) -> Result<Response<CallResp>, Status> {
        let r = r.into_inner();
        let s = self.d.session_for(&r.session).map_err(|e| e.to_status())?;
        self.d.sessions.touch(&s);
        let call_err = |e: CallError| call_status(self.d.mask_error(&s, e));
        let (desc, _) = self.d.registry().handler(&r.r#fn).map_err(call_err)?;
        let args: Value = if r.args_json.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&r.args_json)
                .map_err(|e| call_err(CallError::usage(format!("arguments are not JSON: {e}"))))?
        };
        if !args.is_object() {
            return Err(call_err(CallError::usage(
                "arguments must be a JSON object",
            )));
        }
        let effect = desc.effect_of(&args);
        let reveals = crate::fns::is_reveal(&r.r#fn, &args);
        if s.ro && effect != Effect::Reads {
            return Err(call_err(CallError::new(
                "read_only",
                format!("{} {} in a read-only session", r.r#fn, effect.as_str()),
                exit::DAEMON,
            )));
        }
        // Secrets leave a linked (read-only) project only in an encrypted pack made there.
        if s.ro && reveals {
            return Err(call_err(CallError::new(
                "read_only",
                format!(
                    "{} reveals vault values: not in a read-only session",
                    r.r#fn
                ),
                exit::DAEMON,
            )));
        }
        if reveals && s.reveal_never() {
            return Err(call_err(
                CallError::new(
                    "reveal_denied",
                    format!(
                        "{} reveals vault values: this session set vault.reveal=never",
                        r.r#fn
                    ),
                    exit::DAEMON,
                )
                .with_hint(
                    "clear it with `kage session set vault.reveal=` to allow audited per-call reveals",
                ),
            ));
        }
        // Idempotent retries: the first result of (session, key, fn) answers a repeat with the
        // same arguments; a repeat while the first is still running gets what that one keeps
        // for retries, else is told to wait (exit 5). A result that says its job still runs makes
        // the repeat wait for that job.
        // Revealing calls are never cached: the stored result would hold plaintext secrets and
        // a replay would skip the reveal audit.
        let idem =
            (!r.idempotency_key.is_empty() && effect != Effect::Reads && !reveals).then(|| {
                use sha2::Digest as _;
                Arc::new(IdemKey {
                    d: Arc::clone(&self.d),
                    s: Arc::clone(&s),
                    key: r.idempotency_key.clone(),
                    func: r.r#fn.clone(),
                    args: hex::encode(sha2::Sha256::digest(args.to_string().as_bytes())),
                })
            });
        let cx = Cx {
            d: Arc::clone(&self.d),
            s: Arc::clone(&s),
            exec: false,
            persona: None,
            job: None,
            rps: None,
            scan_threshold: None,
            sent: None,
            browser: None,
        };
        let inflight = match &idem {
            Some(key) => {
                let slot = format!("{}\0{}\0{}", s.id, r.idempotency_key, r.r#fn);
                // Claim the slot first: a call finishing between the lookup and the claim
                // would otherwise run twice.
                let guard = self
                    .d
                    .idem_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(slot.clone())
                    .then(|| InflightGuard {
                        d: Arc::clone(&self.d),
                        slot,
                    });
                if let Some((prev, result)) =
                    self.d.state.idem_get(&s.id, &r.idempotency_key, &r.r#fn)
                {
                    if prev != key.args {
                        return Err(call_err(CallError::usage(format!(
                            "idempotency key {:?} was used for {} with other arguments",
                            r.idempotency_key, r.r#fn
                        ))));
                    }
                    // Stored masked; revealing calls are never cached.
                    let v: Value = serde_json::from_str(&result).map_err(|_| {
                        call_err(CallError::new(
                            "internal",
                            "idempotency cache entry is corrupt",
                            exit::DAEMON,
                        ))
                    })?;
                    let now = crate::fns::jobs::wait_again(&cx, &r.r#fn, &args, &v).await;
                    let v = now.unwrap_or(v);
                    return Ok(Response::new(CallResp {
                        result_json: self.d.mask_output(&s, v).to_string(),
                    }));
                }
                if guard.is_none() {
                    return Err(call_err(CallError::new(
                        "in_progress",
                        format!(
                            "{} with this idempotency key is still running; retry later",
                            r.r#fn
                        ),
                        exit::PENDING,
                    )));
                }
                guard
            }
            None => None,
        };
        let d = Arc::clone(&self.d);
        let has_key = idem.is_some();
        let run = async move {
            let _inflight = inflight;
            let call = d.registry().call(cx, &r.r#fn, args);
            let call = crate::fns::audit::DIRECT.scope((), call);
            let out = match &idem {
                Some(key) => KEY.scope(Arc::clone(key), call).await,
                None => call.await,
            };
            let mut out = out.map_err(|e| call_status(d.mask_error(&s, e)))?;
            let text = match &idem {
                Some(key) if s.reveal_always() => {
                    let text = out.to_string();
                    d.mask_value(&s, &mut out);
                    key.put(&out.to_string());
                    text
                }
                Some(key) => {
                    d.mask_value(&s, &mut out);
                    let text = out.to_string();
                    key.put(&text);
                    text
                }
                None if reveals => out.to_string(),
                None => d.mask_output(&s, out).to_string(),
            };
            Ok(Response::new(CallResp { result_json: text }))
        };
        if !has_key {
            return run.await;
        }
        // A client that leaves must not stop the call between what it does and its key.
        tokio::spawn(run)
            .await
            .map_err(|e| Status::internal(format!("the call stopped: {e}")))?
    }

    type ExecStream = BoxStream<ExecEvent>;

    async fn exec(&self, r: Request<ExecReq>) -> Result<Response<Self::ExecStream>, Status> {
        let r = r.into_inner();
        let s = self.d.session_for(&r.session).map_err(|e| e.to_status())?;
        self.d.sessions.touch(&s);
        if s.ro {
            return Err(call_status(CallError::new(
                "read_only",
                "exec in a read-only session",
                exit::DAEMON,
            )));
        }
        let max_ops = match r.max_ops {
            0 => DEFAULT_MAX_OPS,
            n => n.min(MAX_OPS_CEILING),
        };
        let timeout = match r.timeout_secs {
            0 => DEFAULT_TIMEOUT,
            n => Duration::from_secs(u64::from(n)).min(TIMEOUT_CEILING),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let opts = ExecOptions {
            max_ops,
            timeout: Some(timeout),
            cancel: Arc::clone(&cancel),
            paused: None,
        };
        let (tx, rx) = mpsc::channel::<Result<ExecEvent, Status>>(256);
        let d = Arc::clone(&self.d);
        let watch_tx = tx.clone();
        let cancel_on_drop = Arc::clone(&cancel);
        tokio::spawn(async move {
            watch_tx.closed().await;
            cancel_on_drop.store(true, Ordering::Relaxed);
        });
        d.execs.fetch_add(1, Ordering::Relaxed);
        let exec_guard = ExecGuard(Arc::clone(&d));
        tokio::task::spawn_blocking(move || {
            let _guard = exec_guard;
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let mut state = s.script.blocking_lock();
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if r.reset || state.is_none() {
                *state = Some(kage_script::engine::SessionState::default());
            }
            let st = state.as_mut().expect("just initialised");
            let ptx = tx.clone();
            let (pd, ps) = (Arc::clone(&d), Arc::clone(&s));
            // Printed text never carries vault values (Secret objects print masked already).
            let print = Arc::new(move |line: String| {
                let line = if ps.reveal_always() {
                    line
                } else {
                    crate::daemon::mask_text(&line, &pd.mask_pairs(&ps))
                };
                let _ = ptx.blocking_send(Ok(ExecEvent {
                    ev: Some(exec_event::Ev::Print(line)),
                }));
            });
            let cx = Cx {
                d: Arc::clone(&d),
                s: Arc::clone(&s),
                exec: true,
                persona: None,
                job: None,
                rps: None,
                scan_threshold: None,
                sent: None,
                browser: None,
            };
            let res = d.engine.exec(st, cx, &r.source, &opts, print);
            drop(state);
            drop(_guard);
            d.sessions.touch(&s);
            let ev = match res {
                Ok(v) => {
                    let v = d.mask_output(&s, v);
                    exec_event::Ev::ResultJson(spill(&d, &s, &v).to_string())
                }
                Err(e) => exec_event::Ev::Error(kage_error(d.mask_error(&s, e))),
            };
            let _ = tx.blocking_send(Ok(ExecEvent { ev: Some(ev) }));
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn r#ref(&self, r: Request<RefReq>) -> Result<Response<RefResp>, Status> {
        let r = r.into_inner();
        let d = Arc::clone(&self.d);
        let text = tokio::task::spawn_blocking(move || {
            if r.dump {
                d.engine.dump()
            } else {
                d.engine
                    .reference(&r.query, if r.limit == 0 { 20 } else { r.limit as usize })
            }
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(RefResp { text }))
    }

    type WatchStream = BoxStream<Event>;

    async fn watch(&self, r: Request<WatchReq>) -> Result<Response<Self::WatchStream>, Status> {
        let r = r.into_inner();
        let scope_all = match r.scope.as_str() {
            "all" => true,
            "" => {
                if r.session.is_empty() {
                    false
                } else {
                    self.d
                        .sessions
                        .resolve(&r.session)
                        .is_some_and(|s| s.scope_view() == kage_proxy::ScopeFilter::All)
                }
            }
            _ => false,
        };
        // Subscribe before replaying so nothing falls in between. A live watch starts at the
        // newest persisted event: catching up after a lag resumes there, not at the start.
        let (mut live, head) = if r.since_seq == 0 {
            self.d.events.subscribe_from_head()
        } else {
            (self.d.events.subscribe(), r.since_seq.max(0))
        };
        let (tx, rx) = mpsc::channel::<Result<Event, Status>>(512);
        let d = Arc::clone(&self.d);
        tokio::spawn(async move {
            let wanted = |e: &BusEvent| e.wanted(&r.types, scope_all, r.exchanges, r.rows);
            let mask_pairs = || d.watch_mask_pairs(&r.session);
            let mut last = head;
            // Replay persisted events after `since_seq` (every kept one when it is negative); 0 starts
            // live.
            if r.since_seq != 0
                && !replay_stored(&d.traffic, &mut last, &wanted, &mask_pairs, &tx).await
            {
                return;
            }
            loop {
                tokio::select! {
                    () = d.shutdown.cancelled() => return,
                    () = tx.closed() => return,
                    ev = live.recv() => match ev {
                        Ok(e) => {
                            if e.seq > 0 && e.seq <= last {
                                continue;
                            }
                            if e.seq > 0 {
                                last = e.seq;
                            }
                            if wanted(&e) {
                                let pairs = mask_pairs();
                                if tx
                                    .send(Ok(to_rpc_event(&e, pairs.as_deref())))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            // Rows are not stored: tell the watcher to re-read history.
                            if r.rows {
                                let overflow = Event {
                                    seq: 0,
                                    kind: "exchanges".into(),
                                    line: "KAGE-EVENT exchanges overflow".into(),
                                    json: r#"{"items":[],"overflow":true}"#.into(),
                                    ts: crate::util::now(),
                                };
                                if tx.send(Ok(overflow)).await.is_err() {
                                    return;
                                }
                            }
                            // Catch up from the store, however far behind.
                            if !replay_stored(&d.traffic, &mut last, &wanted, &mask_pairs, &tx).await
                            {
                                return;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type ReadBlobStream = BoxStream<Chunk>;

    async fn read_blob(
        &self,
        r: Request<BlobReq>,
    ) -> Result<Response<Self::ReadBlobStream>, Status> {
        let r = r.into_inner();
        let h = Handle::id_of(&r.exchange, Kind::Exchange)
            .map_err(|e| call_status(CallError::usage(e.to_string())))?;
        let side = if r.part.is_empty() {
            h.sub
                .first()
                .and_then(|p| BodySide::parse(p))
                .unwrap_or(BodySide::Resp)
        } else {
            BodySide::parse(&r.part)
                .ok_or_else(|| call_status(CallError::usage("part must be req or resp")))?
        };
        let version = h.version.as_deref().unwrap_or_default();
        let version = kage_proxy::Version::parse(version).ok_or_else(|| {
            call_status(CallError::usage("version must be wire, original or edited"))
        })?;
        let (raw_offset, raw_len) = match (r.offset, r.len, h.range) {
            (0, 0, Some(range)) => range,
            (o, l, _) => (o, l),
        };
        let (offset, len) = kage_proxy::clamp_range(raw_offset, raw_len);
        let s = self.d.session_for(&r.session).map_err(|e| e.to_status())?;
        self.d.sessions.touch(&s);
        // Raw bytes cannot be masked without changing them: unless the session reveals, a body
        // holding a vault value is refused (and no file reference is handed out).
        let guard = !s.reveal_always();
        let d = Arc::clone(&self.d);
        let id = h.id.clone();
        let (tx, rx) = mpsc::channel::<Result<Chunk, Status>>(8);
        if r.want_ref && !guard && version == kage_proxy::Version::Wire {
            let loc = d
                .traffic
                .blob_location(&id, side)
                .map_err(|e| call_status(crate::util::proxy_err(e)))?;
            if let Some(loc) = loc {
                let _ = tx
                    .send(Ok(blob_ref_chunk(loc, r.decoded, raw_offset, raw_len)))
                    .await;
                return Ok(Response::new(Box::pin(ReceiverStream::new(rx))));
            }
        }
        tokio::task::spawn_blocking(move || {
            if guard {
                let pairs = d.mask_pairs(&s);
                if !pairs.is_empty() {
                    /// Cap on decompressed bytes scanned by `ReadBlob` (stops decompression bombs).
                    const MAX_GUARD_SCAN: u64 = 64 << 20;
                    // Only bytes that could be streamed, plus the longest needle's overlap.
                    let needle = pairs
                        .iter()
                        .map(|p| {
                            p.0.len()
                                .saturating_mul(3)
                                .max(crate::daemon::json_escaped(&p.0).map_or(0, |e| e.len()))
                        })
                        .max()
                        .unwrap_or(0) as u64;
                    // A decoded range needs only its own bytes (and the overlap) scanned; when
                    // they reach past the cap, the stream would hold unscanned bytes.
                    let wanted = offset.saturating_add(len).saturating_add(needle);
                    let covered = r.decoded && wanted <= MAX_GUARD_SCAN;
                    let limit = if covered { wanted } else { MAX_GUARD_SCAN };
                    let part = if side == BodySide::Req {
                        "request"
                    } else {
                        "response"
                    };
                    let refuse = |msg: String| {
                        let _ = tx.blocking_send(Err(call_status(CallError::new(
                            "masked_body",
                            msg,
                            exit::DAEMON,
                        ))));
                    };
                    let check = d
                        .traffic
                        .body_reader_at(&id, side, version, true)
                        .map_err(|e| call_status(crate::util::proxy_err(e)));
                    match check {
                        Err(e) => {
                            let _ = tx.blocking_send(Err(e));
                            return;
                        }
                        Ok((reader, meta)) => {
                            // If a non-identity Content-Encoding could not be decoded and raw bytes
                            // were requested, we cannot prove the encoded bytes hold no vault value.
                            let has_coding = meta.content_encoding.split(',').any(|t| {
                                let t = t.trim();
                                !t.is_empty() && !t.eq_ignore_ascii_case("identity")
                            });
                            if has_coding && !meta.decoded {
                                refuse(format!(
                                    "{part} body of {id} uses undecodable Content-Encoding ({}); cannot verify it holds no vault value (set vault.reveal=always to read raw)",
                                    meta.content_encoding
                                ));
                                return;
                            }
                            match holds_any_bounded(reader, &pairs, limit) {
                                Ok(ScanOutcome::Found) => {
                                    refuse(format!(
                                        "{part} body of {id} contains a vault value; read it with `kage show` (masked) or set vault.reveal=always"
                                    ));
                                    return;
                                }
                                Ok(ScanOutcome::Truncated) if !covered => {
                                    refuse(format!(
                                        "{part} body of {id} exceeds the {} MiB vault scan cap; read a decoded range or set vault.reveal=always",
                                        MAX_GUARD_SCAN >> 20
                                    ));
                                    return;
                                }
                                Ok(ScanOutcome::Clean | ScanOutcome::Truncated) => {}
                                Err(_) if has_coding && !r.decoded => {
                                    refuse(format!(
                                        "{part} body of {id} has malformed Content-Encoding ({}); cannot verify it holds no vault value (set vault.reveal=always to read raw)",
                                        meta.content_encoding
                                    ));
                                    return;
                                }
                                Err(e) => {
                                    let _ = tx.blocking_send(Err(Status::internal(e.to_string())));
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            let (reader, meta) = match d.traffic.body_reader_at(&id, side, version, r.decoded) {
                Ok(x) => x,
                Err(e) => {
                    let _ = tx.blocking_send(Err(call_status(crate::util::proxy_err(e))));
                    return;
                }
            };
            let total = if meta.decoded { 0 } else { meta.total };
            stream_blob_reader(reader, offset, len, total, &tx);
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn status(&self, _r: Request<Empty>) -> Result<Response<StatusResp>, Status> {
        let d = &self.d;
        let file = d.scope.file();
        let v = json!({
            "pid": std::process::id(),
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": kage_rpc::PROTOCOL,
            "mode": if d.managed { "managed" } else { "user" },
            "data": d.paths.data,
            "proxy": d.traffic.proxy_addr(),
            "ca": d.traffic.ca_cert_path(),
            "socket": d.paths.socket,
            "control": d.control.lock().unwrap_or_else(|e| e.into_inner()).map(|a| a.to_string()),
            "uptime_s": now() - d.started_at,
            "idle_exit_s": d.idle_exit.as_secs(),
            "sessions": d.sessions.live().len(),
            "active_work": d.active_work(),
            "scope": {"include": file.include, "exclude": file.exclude, "locked": file.locked, "epoch": d.scope.epoch()},
            "events_seq": d.traffic.last_event_seq().unwrap_or(0),
        });
        Ok(Response::new(StatusResp {
            json: v.to_string(),
        }))
    }
}

/// Outcome of scanning a stream for vault secrets up to a byte cap.
#[derive(Debug, PartialEq, Eq)]
enum ScanOutcome {
    Clean,
    Found,
    /// Reached the byte limit before EOF without finding a secret.
    Truncated,
}

/// Whether the stream contains any plaintext (or JSON/URL-encoded form) of `pairs`, read in chunks
/// with an overlap up to `limit` bytes.
fn holds_any_bounded(
    mut r: impl std::io::Read,
    pairs: &[(String, String)],
    limit: u64,
) -> std::io::Result<ScanOutcome> {
    let mut needles: Vec<String> = Vec::new();
    for (plain, _) in pairs {
        needles.push(plain.clone());
        if let Some(esc) = crate::daemon::json_escaped(plain) {
            needles.push(esc);
        }
        needles.extend(crate::daemon::url_encoded_variants(plain));
    }
    let Some(max) = needles.iter().map(String::len).max() else {
        return Ok(ScanOutcome::Clean);
    };
    let finders: Vec<memchr::memmem::Finder<'_>> = needles
        .iter()
        .map(|n| memchr::memmem::Finder::new(n.as_bytes()))
        .collect();
    let mut chunk = vec![0u8; MAX_CHUNK];
    let mut window = Vec::with_capacity(MAX_CHUNK + max);
    let mut seen: u64 = 0;
    loop {
        if seen >= limit {
            // Probe one more byte to tell EOF from truncation.
            let mut probe = [0u8; 1];
            loop {
                match r.read(&mut probe) {
                    Ok(0) => return Ok(ScanOutcome::Clean),
                    Ok(_) => return Ok(ScanOutcome::Truncated),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        let want = usize::try_from((limit - seen).min(MAX_CHUNK as u64)).unwrap_or(MAX_CHUNK);
        let n = match r.read(&mut chunk[..want]) {
            Ok(0) => return Ok(ScanOutcome::Clean),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        seen += n as u64;
        window.extend_from_slice(&chunk[..n]);
        if finders.iter().any(|f| f.find(&window).is_some()) {
            return Ok(ScanOutcome::Found);
        }
        let keep = (max - 1).min(window.len());
        window.drain(..window.len() - keep);
    }
}

#[cfg(test)]
fn holds_any(
    r: impl std::io::Read,
    pairs: &[(String, String)],
    limit: u64,
) -> std::io::Result<bool> {
    Ok(matches!(
        holds_any_bounded(r, pairs, limit)?,
        ScanOutcome::Found
    ))
}

fn blob_ref_chunk(
    loc: kage_proxy::BlobLocation,
    decoded: bool,
    raw_offset: u64,
    raw_len: u64,
) -> Chunk {
    let sha = hex_to_bytes(&loc.hash);
    Chunk {
        data: Vec::new(),
        offset: raw_offset,
        total: loc.plaintext_size,
        r#ref: Some(BlobRef {
            path: loc.path.display().to_string(),
            compression: loc.compression.to_owned(),
            content_encoding: if decoded {
                loc.content_encoding
            } else {
                String::new()
            },
            offset: raw_offset,
            len: raw_len,
            plaintext_size: loc.plaintext_size,
            sha256: sha,
        }),
    }
}

fn stream_blob_reader(
    mut reader: impl std::io::Read,
    offset: u64,
    len: u64,
    total: u64,
    tx: &mpsc::Sender<Result<Chunk, Status>>,
) {
    use std::io::Read as _;
    if let Err(e) = std::io::copy(&mut reader.by_ref().take(offset), &mut std::io::sink()) {
        let _ = tx.blocking_send(Err(Status::internal(e.to_string())));
        return;
    }
    let mut remaining = len;
    let mut pos = offset;
    let mut buf = vec![0u8; MAX_CHUNK];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(MAX_CHUNK as u64)).unwrap_or(MAX_CHUNK);
        let mut filled = 0;
        while filled < want {
            match reader.read(&mut buf[filled..want]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    let _ = tx.blocking_send(Err(Status::internal(format!("read body: {e}"))));
                    return;
                }
            }
        }
        if filled == 0 {
            break;
        }
        if tx
            .blocking_send(Ok(Chunk {
                data: buf[..filled].to_vec(),
                offset: pos,
                total,
                r#ref: None,
            }))
            .is_err()
        {
            return;
        }
        pos += filled as u64;
        remaining = remaining.saturating_sub(filled as u64);
        if filled < want {
            break;
        }
    }
}

fn hex_to_bytes(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok())
        .collect()
}

/// Decrements `Daemon::execs` when an `Exec` task exits (including early cancel or panic).
struct ExecGuard(Arc<Daemon>);

impl Drop for ExecGuard {
    fn drop(&mut self) {
        self.0.execs.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Frees an idempotency slot when its call ends, however it ends.
struct InflightGuard {
    d: Arc<crate::daemon::Daemon>,
    slot: String,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.d
            .idem_inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.slot);
    }
}

/// A bus event as a watcher receives it, with vault secrets masked when `pairs` is `Some`.
fn to_rpc_event(e: &BusEvent, pairs: Option<&[(String, String)]>) -> Event {
    let mut line = if e.seq > 0 {
        format!("{} seq={}", e.line, e.seq)
    } else {
        e.line.clone()
    };
    let mut json = e.json.clone();
    if let Some(p) = pairs
        && !p.is_empty()
    {
        line = crate::daemon::mask_text_with_url(&line, p);
        if let Ok(mut v) = serde_json::from_str::<Value>(&json) {
            crate::daemon::mask_json_with_url(&mut v, p);
            json = v.to_string();
        } else {
            json = crate::daemon::mask_text_with_url(&json, p);
        }
    }
    Event {
        seq: e.seq,
        kind: e.kind.clone(),
        line,
        json,
        ts: e.ts,
    }
}

/// Sends the stored events after `*last` (batches of 500 until caught up) that `wanted` keeps,
/// advancing `*last`; `false` once the watcher hung up.
async fn replay_stored(
    traffic: &Arc<kage_proxy::Traffic>,
    last: &mut i64,
    wanted: impl Fn(&BusEvent) -> bool,
    mask_pairs: impl Fn() -> Option<Vec<(String, String)>>,
    tx: &mpsc::Sender<Result<Event, Status>>,
) -> bool {
    loop {
        let (t, after) = (Arc::clone(traffic), *last);
        let batch = tokio::task::spawn_blocking(move || t.events_after(after, 500))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        if batch.is_empty() {
            return true;
        }
        for e in batch {
            *last = e.seq;
            let be = BusEvent::from_stored(e);
            if wanted(&be) {
                let pairs = mask_pairs();
                if tx
                    .send(Ok(to_rpc_event(&be, pairs.as_deref())))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ScanOutcome, holds_any, holds_any_bounded};

    #[tokio::test]
    async fn replay_stored_pages_past_one_batch() {
        let dir = std::env::temp_dir().join(format!("kaged-replay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let traffic =
            kage_proxy::Traffic::open(&dir, kage_proxy::TrafficOptions::new("127.0.0.1:0"))
                .expect("traffic");
        let base = traffic.last_event_seq().expect("head");
        for i in 0..1203 {
            traffic
                .append_event("job", "", &format!("KAGE-EVENT job {i}"), "{}")
                .expect("append");
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
        let mut last = base;
        assert!(super::replay_stored(&traffic, &mut last, |_| true, || None, &tx).await);
        assert_eq!(last, base + 1203);
        let mut seqs = Vec::new();
        while let Ok(e) = rx.try_recv() {
            seqs.push(e.expect("event").seq);
        }
        assert_eq!(seqs, ((base + 1)..=(base + 1203)).collect::<Vec<_>>());
        let mut last = base + 1000;
        assert!(super::replay_stored(&traffic, &mut last, |_| true, || None, &tx).await);
        let mut n = 0;
        while rx.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, 203);
        let _ = traffic.close();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn holds_any_finds_escaped_and_respects_limit() {
        let pairs = vec![("p\"w1234".to_owned(), "m".to_owned())];
        assert!(holds_any(&br#"{"a":"p\"w1234"}"#[..], &pairs, 1 << 20).expect("read"));
        assert!(!holds_any(&b"xxxxxxxxxxp\"w1234"[..], &pairs, 5).expect("read"));
        assert_eq!(
            holds_any_bounded(&b"xxxxxxxxxxp\"w1234"[..], &pairs, 5).expect("read"),
            ScanOutcome::Truncated
        );
        let pct_pairs = vec![("tok+a/b=1".to_owned(), "m".to_owned())];
        assert!(holds_any(&b"q=tok%2Ba%2Fb%3D1&z=0"[..], &pct_pairs, 1 << 20).expect("pct"));
        assert!(holds_any(&b"q=tok%2ba%2fb%3d1&z=0"[..], &pct_pairs, 1 << 20).expect("pct lower"));
    }

    #[test]
    fn blob_ref_preserves_raw_unclamped_offset_and_len() {
        let loc = kage_proxy::BlobLocation {
            path: std::path::PathBuf::from("/tmp/b.zst"),
            compression: "zstd",
            content_encoding: "gzip".into(),
            plaintext_size: 1024,
            hash: "deadbeef".into(),
        };
        let chunk = super::blob_ref_chunk(loc, true, 0, 0);
        let bref = chunk.r#ref.expect("blob ref");
        assert_eq!(bref.offset, 0);
        assert_eq!(
            bref.len, 0,
            "raw len=0 must stay 0 so client_blob 512 MiB overflow check runs"
        );
        assert_eq!(bref.content_encoding, "gzip");
    }

    #[tokio::test]
    async fn stream_blob_reader_propagates_read_error_instead_of_truncating() {
        struct FailAfter {
            first: bool,
        }
        impl std::io::Read for FailAfter {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.first {
                    self.first = false;
                    let msg = b"hello";
                    buf[..msg.len()].copy_from_slice(msg);
                    Ok(msg.len())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "corrupt zstd frame",
                    ))
                }
            }
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        tokio::task::spawn_blocking(move || {
            let r = FailAfter { first: true };
            super::stream_blob_reader(r, 0, 1024, 1024, &tx);
        })
        .await
        .expect("join");
        let item = rx.recv().await.expect("error status item");
        let status = item.expect_err("must propagate read error as Status::internal");
        assert_eq!(status.code(), tonic::Code::Internal);
        assert!(status.message().contains("corrupt zstd frame"), "{status}");
    }

    #[tokio::test]
    async fn call_and_exec_mask_vault_secrets_in_errors_under_reveal_never() {
        use kage_rpc::v1::kage_server::Kage as _;
        use tokio_stream::StreamExt as _;

        let td = crate::fns::http::test_support::TestDaemon::new("svc-mask-errors");
        let secret = "sk_live_err_secret_99";
        td.cx
            .d
            .vault
            .secret_set(
                None,
                "token",
                "api_key",
                secret.as_bytes(),
                &serde_json::json!({}),
            )
            .expect("secret");
        td.cx
            .d
            .scope
            .edit(
                crate::scope::RuleList::Include,
                "in.test",
                true,
                &td.cx.s.id,
            )
            .expect("scope include");
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("scope.enforce".into(), "on".into());
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "never".into());

        let svc = super::Service::new(std::sync::Arc::clone(&td.cx.d));
        // 1) Service::call error from out-of-scope URL containing expanded placeholder secret.
        let status = svc
            .call(tonic::Request::new(kage_rpc::v1::CallReq {
                session: td.cx.s.handle(),
                r#fn: "http.send".into(),
                args_json: serde_json::json!({
                    "url": "https://out.test/{{secret:api_key}}"
                })
                .to_string(),
                idempotency_key: String::new(),
            }))
            .await
            .expect_err("out of scope must fail");
        assert!(
            !status.message().contains(secret),
            "Service::call leaked secret in error: {status}"
        );

        // 2) Service::exec error (both top-level and caught via try/catch) must be masked.
        let mut stream = svc
            .exec(tonic::Request::new(kage_rpc::v1::ExecReq {
                session: td.cx.s.handle(),
                source: r#"
                    try {
                        http.send(#{url: "https://out.test/{{secret:api_key}}"});
                    } catch (e) {
                        print(e);
                    }
                    http.send(#{url: "https://out.test/{{secret:api_key}}"});
                "#
                .into(),
                reset: true,
                max_ops: 0,
                timeout_secs: 10,
            }))
            .await
            .expect("exec stream")
            .into_inner();
        let mut saw_print = false;
        let mut saw_error = false;
        while let Some(ev) = stream.next().await {
            let ev = ev.expect("stream ok");
            match ev.ev {
                Some(kage_rpc::v1::exec_event::Ev::Print(line)) => {
                    saw_print = true;
                    assert!(
                        !line.contains(secret),
                        "try/catch print leaked secret: {line}"
                    );
                }
                Some(kage_rpc::v1::exec_event::Ev::Error(e)) => {
                    saw_error = true;
                    assert!(
                        !e.message.contains(secret),
                        "exec error leaked secret: {}",
                        e.message
                    );
                    assert!(
                        !e.hint.contains(secret),
                        "exec hint leaked secret: {}",
                        e.hint
                    );
                    break;
                }
                Some(kage_rpc::v1::exec_event::Ev::ResultJson(_)) => break,
                _ => {}
            }
        }
        assert!(
            saw_print && saw_error,
            "expected both print and error events"
        );
    }

    /// Regression: the key was stored when the call returned, so a client that left during the
    /// wait and tried again started the job a second time.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_retry_after_leaving_during_the_wait_gets_the_same_job() {
        use kage_rpc::v1::kage_server::Kage as _;

        let td = crate::fns::http::test_support::TestDaemon::new("svc-idem-wait");
        let svc = super::Service::new(std::sync::Arc::clone(&td.cx.d));
        let start = || {
            svc.call(tonic::Request::new(kage_rpc::v1::CallReq {
                session: td.cx.s.handle(),
                r#fn: "job.start".into(),
                args_json: r#"{"kind":"script","source":"loop {}","wait":1}"#.into(),
                idempotency_key: "k1".into(),
            }))
        };
        let jobs = || crate::jobs::list(&td.cx.d.state, 10).expect("jobs");
        let started = async {
            while jobs().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            r = start() => panic!("the job outlasts the client: {r:?}"),
            () = started => {}
        }
        let retry = async || loop {
            match start().await {
                Ok(r) => {
                    let json = r.into_inner().result_json;
                    break serde_json::from_str::<serde_json::Value>(&json).expect("json");
                }
                // The first call is between the job's row and its key.
                Err(e) if e.message().contains("still running") => {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                Err(e) => panic!("{e}"),
            }
        };
        let again = retry().await;
        let job = jobs()[0].clone();
        let live = td.cx.d.jobs.live(job["id"].as_i64().expect("id"));
        let mut live = live.expect("the job runs");
        live.cancel.cancel();
        live.done.wait_for(|done| *done).await.expect("done");
        let ended = retry().await;

        assert_eq!(jobs().len(), 1, "{:?}", jobs());
        assert_eq!(again["job"], job["job"]);
        assert_eq!(again["pending"], true, "{again}");
        // The kept result says `pending` for good: a retry that read it would never end.
        assert_eq!(ended["job"], job["job"]);
        assert_eq!(ended["state"], "cancelled", "{ended}");
        assert!(ended.get("pending").is_none(), "{ended}");
        assert_eq!(ended["top"], serde_json::json!([]), "{ended}");
    }

    #[tokio::test]
    async fn watch_masks_replayed_and_live_events_unless_writable_reveal_always() {
        use kage_rpc::v1::kage_server::Kage as _;
        use tokio_stream::StreamExt as _;

        let td = crate::fns::http::test_support::TestDaemon::new("svc-watch-mask");
        let secret = "sk_live_watch+sec=1";
        let secret_pct = "sk_live_watch%2Bsec%3D1";
        td.cx
            .d
            .vault
            .secret_set(
                None,
                "token",
                "api_key",
                secret.as_bytes(),
                &serde_json::json!({}),
            )
            .expect("secret");
        td.cx.d.events.emit(
            "held",
            "",
            &format!("GET https://t.test/?k={secret_pct}"),
            serde_json::json!({"url": format!("https://t.test/?k={secret}")}),
        );

        let svc = super::Service::new(std::sync::Arc::clone(&td.cx.d));
        // Empty session_ref: replayed event must be masked and remain valid JSON.
        let mut s_empty = svc
            .watch(tonic::Request::new(kage_rpc::v1::WatchReq {
                session: String::new(),
                types: vec!["held".into()],
                since_seq: -1,
                scope: "all".into(),
                exchanges: false,
                rows: false,
            }))
            .await
            .expect("watch")
            .into_inner();
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), s_empty.next())
            .await
            .expect("timeout")
            .expect("event")
            .expect("ok");
        assert!(
            !ev.line.contains(secret) && !ev.line.contains(secret_pct),
            "{}",
            ev.line
        );
        assert!(!ev.json.contains(secret), "{}", ev.json);
        let parsed: serde_json::Value = serde_json::from_str(&ev.json).expect("valid json");
        assert!(parsed["url"].as_str().unwrap().contains("‹"), "{parsed}");

        // Live event on vault.reveal=never session is masked.
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "never".into());
        let mut s_never = svc
            .watch(tonic::Request::new(kage_rpc::v1::WatchReq {
                session: td.cx.s.handle(),
                types: vec!["tap".into()],
                since_seq: 0,
                scope: "all".into(),
                exchanges: false,
                rows: false,
            }))
            .await
            .expect("watch never")
            .into_inner();
        td.cx.d.events.emit(
            "tap",
            &td.cx.s.id,
            &format!("tap=t1 GET https://t.test/?k={secret}"),
            serde_json::json!({"url": format!("https://t.test/?k={secret_pct}")}),
        );
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), s_never.next())
            .await
            .expect("timeout")
            .expect("event")
            .expect("ok");
        assert!(!ev.line.contains(secret), "{}", ev.line);
        assert!(!ev.json.contains(secret_pct), "{}", ev.json);

        // Writable session with vault.reveal=always sees unmasked events.
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());
        let mut s_always = svc
            .watch(tonic::Request::new(kage_rpc::v1::WatchReq {
                session: td.cx.s.handle(),
                types: vec!["held".into()],
                since_seq: -1,
                scope: "all".into(),
                exchanges: false,
                rows: false,
            }))
            .await
            .expect("watch always")
            .into_inner();
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), s_always.next())
            .await
            .expect("timeout")
            .expect("event")
            .expect("ok");
        assert!(ev.json.contains(secret), "{}", ev.json);
    }

    #[tokio::test]
    async fn spill_always_masks_disk_file_even_under_reveal_always_while_inline_stays_unmasked() {
        let td = crate::fns::http::test_support::TestDaemon::new("svc-spill-mask");
        let secret = "sk_live_spill_secret_77";
        td.cx
            .d
            .vault
            .secret_set(
                None,
                "token",
                "spilled_tok",
                secret.as_bytes(),
                &serde_json::json!({}),
            )
            .expect("secret");
        td.cx
            .s
            .settings
            .lock()
            .unwrap()
            .insert("vault.reveal".into(), "always".into());

        // Inline result (<= MAX_EXEC_RESULT) stays unmasked under reveal=always.
        let small = serde_json::json!({"val": secret});
        let inline = super::spill(&td.cx.d, &td.cx.s, &small);
        assert_eq!(inline["val"], secret);

        // Spilled result (> MAX_EXEC_RESULT) is ALWAYS masked before hitting disk.
        let big = serde_json::json!({
            "secret": secret,
            "pad": "x".repeat(super::MAX_EXEC_RESULT + 1024),
        });
        let spilled = super::spill(&td.cx.d, &td.cx.s, &big);
        assert_eq!(spilled["truncated"], true);
        let preview = spilled["preview"].as_str().expect("preview");
        assert!(
            !preview.contains(secret),
            "preview leaked secret: {preview}"
        );
        let handle = spilled["out"].as_str().expect("out handle");
        let id = handle.strip_prefix("kage://out/").expect("out id");
        let on_disk =
            std::fs::read_to_string(td.cx.d.paths.dir.join("out").join(format!("{id}.json")))
                .expect("spilled file on disk");
        assert!(
            !on_disk.contains(secret),
            "spilled file on disk leaked plaintext secret"
        );
        assert!(on_disk.contains("‹"), "spilled file must contain mask");
    }
}

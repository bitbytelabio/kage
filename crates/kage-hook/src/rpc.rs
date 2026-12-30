//! `local_rpc(method, params)`: tamper hooks call a helper process the operator runs (a Frida
//! bridge, a crypto sidecar) over a Unix socket. Off until the embedding process calls
//! [`enable_local_rpc`] (kaged `--hook-rpc`). Filters, recipes and hook dry runs
//! ([`without_local_rpc`]) on the hook engine fail it, and engines built with
//! [`register_stdlib`](crate::register_stdlib) do not have it.
//!
//! Each call opens a fresh connection, writes one JSON-RPC 2.0 request line
//! (`{"jsonrpc":"2.0","id":n,"method":…,"params":…}`, `params` only when given) and reads one
//! reply line: its `result` comes back as a script value, its `error` throws `error.message`.
//! The connection is never half-closed, since helpers that close on a peer's shutdown (Node's
//! default) would drop the reply. A call is bounded by the configured timeout and by the hook's
//! deadline; a reply over 1 MiB fails. At most [`MAX_IN_FLIGHT`] calls wait on the helper at
//! once, so a stuck helper cannot hold every blocking thread; more fail at once.

use std::cell::Cell;
use std::io;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rhai::{Dynamic, Engine};
use serde_json::Value;

use crate::engine::{self, MAX_DATA_BYTES};
use crate::stdlib::{Fallible, json_compact};

/// The helper `local_rpc` reaches.
#[derive(Clone, Debug)]
pub struct LocalRpc {
    /// Unix socket the helper listens on.
    pub socket: PathBuf,
    /// Longest one call may take; the hook's deadline may cut a call shorter.
    pub timeout: Duration,
}

/// Most `local_rpc` calls waiting on the helper at once, process-wide.
pub const MAX_IN_FLIGHT: usize = 32;

static CONFIG: OnceLock<LocalRpc> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Set while [`without_local_rpc`] runs on this thread.
    static DRY_RUN: Cell<bool> = const { Cell::new(false) };
}

/// Enables `local_rpc` in tamper hooks for the rest of the process. The first call wins; a
/// later one gets its config back unapplied.
pub fn enable_local_rpc(cfg: LocalRpc) -> Result<(), LocalRpc> {
    CONFIG.set(cfg)
}

/// The `--hook-rpc` settings, when `local_rpc` is enabled.
pub fn local_rpc_config() -> Option<&'static LocalRpc> {
    CONFIG.get()
}

/// The call timeout of an enabled `local_rpc`; hook budgets grow by it.
pub fn local_rpc_timeout() -> Option<Duration> {
    CONFIG.get().map(|c| c.timeout)
}

/// Runs `f` with `local_rpc` refused in the hooks it runs on this thread. Dry runs use it: the
/// helper may have side effects, and a dry run promises none.
pub fn without_local_rpc<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            DRY_RUN.set(self.0);
        }
    }
    let _restore = Restore(DRY_RUN.replace(true));
    f()
}

/// One of the [`MAX_IN_FLIGHT`] call slots, released on drop.
struct Slot;

impl Slot {
    fn take() -> Option<Slot> {
        IN_FLIGHT
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_IN_FLIGHT).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn register(engine: &mut Engine) {
    engine
        .register_fn("local_rpc", |method: &str| call(method, None))
        .register_fn("local_rpc", |method: &str, params: Dynamic| {
            call(method, Some(&params))
        });
}

fn call(method: &str, params: Option<&Dynamic>) -> Fallible<Dynamic> {
    // Checked first, so filters, recipes and dry runs get the same answer whether or not it is
    // enabled.
    let Some(run) = engine::hook_run() else {
        return Err("local_rpc: only tamper hooks can call it".into());
    };
    if DRY_RUN.get() {
        return Err(
            "local_rpc: dry runs never call the helper; try the hook on live traffic".into(),
        );
    }
    let Some(cfg) = CONFIG.get() else {
        return Err(
            "local_rpc: disabled; it needs the daemon flag --hook-rpc unix:///path/to.sock".into(),
        );
    };
    if method.is_empty() {
        return Err("local_rpc: method must not be empty".into());
    }
    let Some(_slot) = Slot::take() else {
        return Err(format!(
            "local_rpc: {method}: {MAX_IN_FLIGHT} calls already wait on the helper"
        )
        .into());
    };
    let start = Instant::now();
    // `hook_bound`: the hook's deadline, not the helper timeout, ends the call.
    let (deadline, hook_bound) = match run.deadline {
        Some(d) if d <= start + cfg.timeout => (d, true),
        _ => (start + cfg.timeout, false),
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":{}",
        Value::from(method)
    )
    .into_bytes();
    if let Some(params) = params {
        req.extend_from_slice(b",\"params\":");
        req.extend_from_slice(&json_compact(params, "local_rpc")?);
    }
    req.extend_from_slice(b"}\n");
    match exchange(&cfg.socket, &req, deadline) {
        Ok(reply) => parse_reply(method, &reply),
        Err(Fail::TimedOut) => {
            // The hook ran out of time, not just the helper: fail the run even if the script
            // catches this error.
            if hook_bound {
                engine::trip_timeout();
            }
            let ms = deadline.saturating_duration_since(start).as_millis();
            Err(format!("local_rpc: {method}: no reply within {ms} ms").into())
        }
        Err(Fail::TooLarge) => {
            Err(format!("local_rpc: {method}: reply exceeds {MAX_DATA_BYTES} bytes").into())
        }
        Err(Fail::Io(op, e)) => {
            Err(format!("local_rpc: {op} {}: {e}", cfg.socket.display()).into())
        }
    }
}

/// Why an exchange with the helper failed.
enum Fail {
    TimedOut,
    TooLarge,
    Io(&'static str, io::Error),
}

impl Fail {
    /// Maps an error of step `op`; socket timeouts surface as `WouldBlock` or `TimedOut`.
    fn io(op: &'static str) -> impl FnOnce(io::Error) -> Fail {
        move |e| match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Fail::TimedOut,
            _ => Fail::Io(op, e),
        }
    }
}

/// Sends `req` on a fresh connection and reads the reply up to its first newline, or EOF.
#[cfg(unix)]
fn exchange(socket: &Path, req: &[u8], deadline: Instant) -> Result<Vec<u8>, Fail> {
    // A zero std socket timeout is an error, so what is left is at least 1 ms.
    let remaining = || {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(Fail::TimedOut)
        } else {
            Ok(left.max(Duration::from_millis(1)))
        }
    };
    let mut stream = connect(socket, remaining()?).map_err(Fail::io("connect"))?;
    let mut sent = 0;
    while sent < req.len() {
        settle_timeout(stream.set_write_timeout(Some(remaining()?))).map_err(Fail::io("write"))?;
        match stream.write(&req[sent..]) {
            Ok(0) => return Err(Fail::Io("write", io::ErrorKind::WriteZero.into())),
            Ok(n) => sent += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Fail::io("write")(e)),
        }
    }
    let mut reply = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        settle_timeout(stream.set_read_timeout(Some(remaining()?))).map_err(Fail::io("read"))?;
        let n = match stream.read(&mut chunk) {
            Ok(0) => return Ok(reply),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Fail::io("read")(e)),
        };
        let line_end = chunk[..n].iter().position(|&b| b == b'\n');
        let part = &chunk[..line_end.unwrap_or(n)];
        if reply.len() + part.len() > MAX_DATA_BYTES {
            return Err(Fail::TooLarge);
        }
        reply.extend_from_slice(part);
        if line_end.is_some() {
            return Ok(reply);
        }
    }
}

/// The outcome of a socket timeout update. Once the peer has closed, macOS refuses every socket
/// option with EINVAL; reads and writes then return at once, so the update is not needed.
#[cfg(unix)]
fn settle_timeout(set: io::Result<()>) -> io::Result<()> {
    match set {
        Err(e) if e.kind() == io::ErrorKind::InvalidInput && e.raw_os_error().is_some() => Ok(()),
        other => other,
    }
}

#[cfg(not(unix))]
fn exchange(_socket: &Path, _req: &[u8], _deadline: Instant) -> Result<Vec<u8>, Fail> {
    Err(Fail::Io(
        "connect",
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix sockets are unavailable on this platform",
        ),
    ))
}

/// Connects without waiting past `timeout`. Linux waits on a full listen backlog for the send
/// timeout instead of failing (a stuck one-thread Python helper has a backlog of 5), so connect
/// returns EAGAIN after the timeout instead of hanging the hook thread.
#[cfg(target_os = "linux")]
fn connect(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{self, AddressFamily, SockFlag, SockType, UnixAddr, sockopt};
    use nix::sys::time::{TimeVal, TimeValLike};

    let fd = socket::socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    let micros = i64::try_from(timeout.as_micros()).unwrap_or(i64::MAX);
    socket::setsockopt(&fd, sockopt::SendTimeout, &TimeVal::microseconds(micros))?;
    socket::connect(fd.as_raw_fd(), &UnixAddr::new(path)?)?;
    Ok(UnixStream::from(fd))
}

/// Connects; macOS and the BSDs refuse a full listen backlog at once, so this never waits.
#[cfg(all(unix, not(target_os = "linux")))]
fn connect(path: &Path, _timeout: Duration) -> io::Result<UnixStream> {
    UnixStream::connect(path)
}

/// The `result` of a JSON-RPC reply line, or its `error` as a thrown message. `jsonrpc` and
/// `id` are accepted unchecked.
fn parse_reply(method: &str, reply: &[u8]) -> Fallible<Dynamic> {
    if reply.trim_ascii().is_empty() {
        return Err(format!(
            "local_rpc: {method}: the helper closed the connection without a reply"
        )
        .into());
    }
    let reply: Value = serde_json::from_slice(reply)
        .map_err(|e| format!("local_rpc: {method}: bad reply: {e}"))?;
    let Value::Object(mut reply) = reply else {
        return Err(format!("local_rpc: {method}: bad reply: expected a JSON object").into());
    };
    match reply.remove("error") {
        None | Some(Value::Null) => {}
        Some(err) => {
            let msg = match &err {
                Value::Object(o) => match o.get("message") {
                    Some(Value::String(m)) => m.clone(),
                    _ => err.to_string(),
                },
                Value::String(s) => s.clone(),
                _ => err.to_string(),
            };
            return Err(format!("local_rpc: {method}: {msg}").into());
        }
    }
    let result = reply
        .remove("result")
        .ok_or_else(|| format!("local_rpc: {method}: bad reply: no result or error"))?;
    serde_json::from_value::<Dynamic>(result)
        .map_err(|e| format!("local_rpc: {method}: bad reply: {e}").into())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A helper that writes its reply in pieces and closes can be gone before the last read;
    /// macOS then rejects the read-timeout update, which must not fail the call.
    #[test]
    fn timeout_update_after_the_peer_closed_still_reads_the_reply() {
        let (mut ours, mut helper) = UnixStream::pair().expect("socket pair");
        helper.write_all(b"{\"result\":1}").expect("write");
        drop(helper);
        settle_timeout(ours.set_read_timeout(Some(Duration::from_millis(1))))
            .expect("a closed peer does not fail the timeout update");
        let mut reply = Vec::new();
        ours.read_to_end(&mut reply).expect("read");
        assert_eq!(reply, b"{\"result\":1}");
    }
}

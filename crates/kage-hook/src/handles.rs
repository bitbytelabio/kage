//! The `req` and `resp` values scripts receive.
//!
//! Both handles share one [`RunState`], so a write is visible to every copy of the handle a
//! script makes (passing `req` to a helper function, for example). Writes that a phase does not
//! allow throw, and are also recorded so that a script cannot hide them with `try`/`catch`.

use std::sync::{Arc, Mutex, MutexGuard};

use kage_http::canonical_key;
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, INT, ImmutableString, Map};

use crate::engine::MAX_DATA_BYTES;
use crate::{Headers, Phase, Request, Response, WsMessage};

/// Maximum total header values a hook may store on a request or response.
const MAX_HEADER_VALUES: usize = 512;
/// Maximum total bytes across all header names and values on a request or response.
const MAX_HEADER_BYTES: usize = MAX_DATA_BYTES;

type Fallible<T> = Result<T, Box<EvalAltResult>>;

/// What a run reads and writes; the caller copies it back only when the run succeeds.
pub(crate) struct RunState {
    phase: Phase,
    pub(crate) req: Request,
    pub(crate) resp: Response,
    pub(crate) ws: WsMessage,
    pub(crate) violation: Option<String>,
}

pub(crate) type Shared = Arc<Mutex<RunState>>;

impl RunState {
    pub(crate) fn shared(phase: Phase, req: Request, resp: Response) -> Shared {
        Arc::new(Mutex::new(RunState {
            phase,
            req,
            resp,
            ws: WsMessage::default(),
            violation: None,
        }))
    }

    /// State of a `ws_message` run: the handshake `req` and the message.
    pub(crate) fn shared_ws(req: Request, ws: WsMessage) -> Shared {
        Arc::new(Mutex::new(RunState {
            phase: Phase::WsMessage,
            req,
            resp: Response::default(),
            ws,
            violation: None,
        }))
    }

    /// Records the first forbidden write and returns the error the script sees.
    fn forbid(&mut self, detail: String) -> Box<EvalAltResult> {
        let err = format!("forbidden mutation: {detail}").into();
        self.violation.get_or_insert(detail);
        err
    }
}

pub(crate) fn lock(state: &Shared) -> MutexGuard<'_, RunState> {
    // A poisoned lock means a native function panicked mid-run; that panic already propagates.
    state.lock().expect("hook run state lock")
}

#[derive(Clone)]
pub(crate) struct ReqHandle(pub(crate) Shared);

#[derive(Clone)]
pub(crate) struct RespHandle(pub(crate) Shared);

#[derive(Clone)]
pub(crate) struct WsMsgHandle(pub(crate) Shared);

impl WsMsgHandle {
    fn read<R>(&self, f: impl FnOnce(&WsMessage) -> R) -> R {
        f(&lock(&self.0).ws)
    }

    fn write(&self, f: impl FnOnce(&mut WsMessage)) {
        f(&mut lock(&self.0).ws);
    }
}

impl ReqHandle {
    fn read<R>(&self, f: impl FnOnce(&Request) -> R) -> R {
        f(&lock(&self.0).req)
    }

    /// Applies `f` unless the request is read-only in this phase.
    fn write(&self, field: &str, f: impl FnOnce(&mut Request)) -> Fallible<()> {
        let mut st = lock(&self.0);
        if st.phase != Phase::Request {
            let phase = st.phase.as_str();
            return Err(st.forbid(format!("write to req.{field} in the {phase} phase")));
        }
        f(&mut st.req);
        Ok(())
    }

    /// The request target never changes: rejects writes to `scheme`, `host` and `port`.
    fn forbid_target(&self, field: &str) -> Fallible<()> {
        Err(lock(&self.0).forbid(format!("write to req.{field}")))
    }
}

impl RespHandle {
    fn read<R>(&self, f: impl FnOnce(&Response) -> R) -> R {
        f(&lock(&self.0).resp)
    }

    fn write(&self, f: impl FnOnce(&mut Response)) {
        f(&mut lock(&self.0).resp);
    }
}

/// A handle whose headers scripts can read and edit.
trait HeaderView: Clone + Send + Sync + 'static {
    fn headers<R>(&self, f: impl FnOnce(&Headers) -> R) -> R;
    fn headers_mut(&self, f: impl FnOnce(&mut Headers) -> Fallible<()>) -> Fallible<()>;
}

impl HeaderView for ReqHandle {
    fn headers<R>(&self, f: impl FnOnce(&Headers) -> R) -> R {
        self.read(|r| f(&r.headers))
    }

    fn headers_mut(&self, f: impl FnOnce(&mut Headers) -> Fallible<()>) -> Fallible<()> {
        let mut st = lock(&self.0);
        if st.phase != Phase::Request {
            let phase = st.phase.as_str();
            return Err(st.forbid(format!("write to req.headers in the {phase} phase")));
        }
        f(&mut st.req.headers)
    }
}

impl HeaderView for RespHandle {
    fn headers<R>(&self, f: impl FnOnce(&Headers) -> R) -> R {
        self.read(|r| f(&r.headers))
    }

    fn headers_mut(&self, f: impl FnOnce(&mut Headers) -> Fallible<()>) -> Fallible<()> {
        f(&mut lock(&self.0).resp.headers)
    }
}

fn headers_usage(hs: &Headers) -> (usize, usize) {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for (k, vs) in hs {
        count = count.saturating_add(vs.len());
        bytes = bytes.saturating_add(k.len());
        for v in vs {
            bytes = bytes.saturating_add(v.len());
        }
    }
    (count, bytes)
}

pub(crate) fn register(engine: &mut Engine) {
    register_request(engine);
    register_response(engine);
    register_ws_message(engine);
    register_headers::<ReqHandle>(engine);
    register_headers::<RespHandle>(engine);
}

/// Reads a string field of a request.
type FieldRef = fn(&Request) -> &str;
/// Borrows a string field of a request for writing.
type FieldMut = fn(&mut Request) -> &mut String;

fn register_request(engine: &mut Engine) {
    engine.register_type_with_name::<ReqHandle>("Request");
    let target: [(&str, FieldRef); 3] = [
        ("scheme", |r| &r.scheme),
        ("host", |r| &r.host),
        ("port", |r| &r.port),
    ];
    for (name, get) in target {
        engine
            .register_get(name, move |h: &mut ReqHandle| -> ImmutableString {
                h.read(|r| get(r).into())
            })
            .register_set(name, move |h: &mut ReqHandle, _: Dynamic| -> Fallible<()> {
                h.forbid_target(name)
            });
    }
    let editable: [(&str, FieldRef, FieldMut); 3] = [
        ("method", |r| &r.method, |r| &mut r.method),
        ("path", |r| &r.path, |r| &mut r.path),
        ("raw_query", |r| &r.raw_query, |r| &mut r.raw_query),
    ];
    for (name, get, get_mut) in editable {
        engine
            .register_get(name, move |h: &mut ReqHandle| -> ImmutableString {
                h.read(|r| get(r).into())
            })
            .register_set(
                name,
                move |h: &mut ReqHandle, v: ImmutableString| -> Fallible<()> {
                    h.write(name, |r| *get_mut(r) = v.into())
                },
            );
    }
    engine
        .register_get("body", |h: &mut ReqHandle| -> Blob {
            h.read(|r| r.body.clone())
        })
        .register_set("body", |h: &mut ReqHandle, v: Blob| -> Fallible<()> {
            h.write("body", |r| r.body = v)
        })
        .register_set(
            "body",
            |h: &mut ReqHandle, v: ImmutableString| -> Fallible<()> {
                h.write("body", |r| r.body = v.as_bytes().to_vec())
            },
        )
        .register_get("body_text", |h: &mut ReqHandle| -> String {
            h.read(|r| kage_charset::decode(content_type(&r.headers), &r.body).into_owned())
        })
        .register_set(
            "body_text",
            |h: &mut ReqHandle, v: ImmutableString| -> Fallible<()> {
                h.write("body_text", |r| {
                    r.body = encode_like(&r.headers, &r.body, &v);
                })
            },
        );
}

/// The Content-Type of hook `headers` (`""` when none).
fn content_type(headers: &Headers) -> &str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .and_then(|(_, vs)| vs.first())
        .map_or("", String::as_str)
}

/// `text` in the charset the current `body` is in, so `body_text` writes back what it read.
fn encode_like(headers: &Headers, body: &[u8], text: &str) -> Vec<u8> {
    let encoding = kage_charset::body_encoding(content_type(headers), body);
    kage_charset::encode(encoding, text).into_owned()
}

fn register_response(engine: &mut Engine) {
    engine
        .register_type_with_name::<RespHandle>("Response")
        .register_get_set(
            "status",
            |h: &mut RespHandle| -> INT { h.read(|r| r.status) },
            |h: &mut RespHandle, v: INT| h.write(|r| r.status = v),
        )
        .register_get("body", |h: &mut RespHandle| -> Blob {
            h.read(|r| r.body.clone())
        })
        .register_set("body", |h: &mut RespHandle, v: Blob| {
            h.write(|r| r.body = v);
        })
        .register_set("body", |h: &mut RespHandle, v: ImmutableString| {
            h.write(|r| r.body = v.as_bytes().to_vec());
        })
        .register_get("body_text", |h: &mut RespHandle| -> String {
            h.read(|r| kage_charset::decode(content_type(&r.headers), &r.body).into_owned())
        })
        .register_set("body_text", |h: &mut RespHandle, v: ImmutableString| {
            h.write(|r| r.body = encode_like(&r.headers, &r.body, &v));
        });
}

fn register_ws_message(engine: &mut Engine) {
    engine
        .register_type_with_name::<WsMsgHandle>("WsMessage")
        .register_get("direction", |h: &mut WsMsgHandle| -> ImmutableString {
            h.read(|m| if m.from_client { "c2s" } else { "s2c" }.into())
        })
        .register_get("kind", |h: &mut WsMsgHandle| -> ImmutableString {
            h.read(|m| if m.binary { "binary" } else { "text" }.into())
        })
        .register_get("body", |h: &mut WsMsgHandle| -> Blob {
            h.read(|m| m.body.clone())
        })
        .register_set("body", |h: &mut WsMsgHandle, v: Blob| {
            h.write(|m| m.body = v);
        })
        .register_set("body", |h: &mut WsMsgHandle, v: ImmutableString| {
            h.write(|m| m.body = v.as_bytes().to_vec());
        })
        .register_get("body_text", |h: &mut WsMsgHandle| -> String {
            h.read(|m| String::from_utf8_lossy(&m.body).into_owned())
        })
        .register_set("body_text", |h: &mut WsMsgHandle, v: ImmutableString| {
            h.write(|m| m.body = v.as_bytes().to_vec());
        })
        .register_fn("drop", |h: &mut WsMsgHandle| h.write(|m| m.dropped = true));
}

fn register_headers<H: HeaderView>(engine: &mut Engine) {
    engine
        .register_get("headers", |h: &mut H| -> Map {
            h.headers(|hs| {
                hs.iter()
                    .map(|(k, vs)| (k.as_str().into(), Dynamic::from_array(str_array(vs))))
                    .collect()
            })
        })
        .register_fn("get_header", |h: &mut H, name: &str| -> Dynamic {
            h.headers(|hs| {
                matching(hs, name)
                    .find_map(|(_, vs)| vs.first())
                    .map_or(Dynamic::UNIT, |v| v.as_str().into())
            })
        })
        .register_fn("header_values", |h: &mut H, name: &str| -> Array {
            h.headers(|hs| {
                matching(hs, name)
                    .flat_map(|(_, vs)| vs.iter().map(|v| v.as_str().into()))
                    .collect()
            })
        })
        .register_fn(
            "set_header",
            |h: &mut H, name: &str, value: &str| -> Fallible<()> {
                h.headers_mut(|hs| {
                    let key = canonical_key(name);
                    let mut count = 0usize;
                    let mut bytes = 0usize;
                    for (k, vs) in hs.iter() {
                        if k.eq_ignore_ascii_case(name) {
                            continue;
                        }
                        count = count.saturating_add(vs.len());
                        bytes = bytes.saturating_add(k.len());
                        for v in vs {
                            bytes = bytes.saturating_add(v.len());
                        }
                    }
                    if count.saturating_add(1) > MAX_HEADER_VALUES {
                        return Err(format!("headers exceed {MAX_HEADER_VALUES} values").into());
                    }
                    if bytes.saturating_add(key.len()).saturating_add(value.len())
                        > MAX_HEADER_BYTES
                    {
                        return Err(format!("headers exceed {MAX_HEADER_BYTES} bytes").into());
                    }
                    hs.retain(|k, _| !k.eq_ignore_ascii_case(name));
                    hs.insert(key, vec![value.to_owned()]);
                    Ok(())
                })
            },
        )
        .register_fn(
            "add_header",
            |h: &mut H, name: &str, value: &str| -> Fallible<()> {
                h.headers_mut(|hs| {
                    let (count, bytes) = headers_usage(hs);
                    let existing = hs.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned();
                    let extra_key = if existing.is_some() { 0 } else { name.len() };
                    if count.saturating_add(1) > MAX_HEADER_VALUES {
                        return Err(format!("headers exceed {MAX_HEADER_VALUES} values").into());
                    }
                    if bytes.saturating_add(extra_key).saturating_add(value.len())
                        > MAX_HEADER_BYTES
                    {
                        return Err(format!("headers exceed {MAX_HEADER_BYTES} bytes").into());
                    }
                    let key = existing.unwrap_or_else(|| canonical_key(name));
                    hs.entry(key).or_default().push(value.to_owned());
                    Ok(())
                })
            },
        )
        .register_fn("del_header", |h: &mut H, name: &str| -> Fallible<()> {
            h.headers_mut(|hs| {
                hs.retain(|k, _| !k.eq_ignore_ascii_case(name));
                Ok(())
            })
        });
}

fn matching<'a>(
    hs: &'a Headers,
    name: &'a str,
) -> impl Iterator<Item = (&'a String, &'a Vec<String>)> {
    hs.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name))
}

fn str_array(vs: &[String]) -> Array {
    vs.iter().map(|v| v.as_str().into()).collect()
}

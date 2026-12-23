//! A veto of the embedder on what tagged clients send through the proxy.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Weak};

use kage_engine::{Breakpoint, BreakpointFuture, Flow, FlowResponse, Headers, Verdict, WsFrame};
use kage_query::Sides;
use kage_rewrite::{ACTION_DROP, OUTCOME_APPLIED, PHASE_REQUEST, SOURCE_KIND_GUARD, TraceLine};

use crate::error::ReplayError;
use crate::intercept::Intercept;
use crate::rewrite::edits::FlowEdits;
use crate::rewrite::flow::proxy_tag;
use crate::store::{Traffic, host_only};

/// One proxied request as a [`RequestGuard`] sees it.
#[derive(Debug, Clone)]
pub struct GuardedRequest<'a> {
    /// Source tag of the client, never empty.
    pub tag: &'a str,
    /// `CONNECT` for a tunnel.
    pub method: &'a str,
    /// Absolute; `host:port` of a tunnel, or `udp://host:port` of a SOCKS5 UDP association
    /// (which may then reach any host). For each tunnel it allows, the guard is also asked
    /// about `tcp://host:port`: whether bytes the proxy cannot read may pass in it. If not, the
    /// plain HTTP and WebSocket handshakes in it are put to the guard like any other request,
    /// and what is neither those nor TLS ends the tunnel.
    pub url: String,
    pub headers: &'a Headers,
    /// `None` in the early call, before the body is read.
    pub body: Option<&'a [u8]>,
}

/// Decides on a request; `Err` holds why it is refused.
///
/// It is asked twice: when the head arrives (tunnels and WebSocket upgrades too), where a
/// refusal is a `403` with the reason, and once more on the request as it goes out, after
/// rewrite rules, hooks and Intercept, where a refusal is an empty `502` and the recorded
/// exchange is marked dropped. A body over the buffer limit streams and gets no second call. A
/// guard that panics refuses.
///
/// Requests kage sends itself for a tag are asked about once, as they go out: replays that skip
/// the proxy, WebSocket replays and [`Traffic::ws_open`]. Their refusal is
/// [`ReplayError::Blocked`](crate::ReplayError::Blocked).
pub type RequestGuard = Arc<dyn Fn(&GuardedRequest<'_>) -> Result<(), String> + Send + Sync>;

impl Traffic {
    /// Sets (or clears) the guard of requests from clients with a source tag.
    pub fn set_request_guard(&self, guard: Option<RequestGuard>) {
        *self.guard.write().unwrap_or_else(|e| e.into_inner()) = guard;
    }

    /// Whether the proxy reads the requests to `target` (`host:port`), not tunneling them: a
    /// passthrough rule or a host that refused its certificate makes it opaque.
    pub fn inspects(&self, target: &str) -> bool {
        !self.tunneling(&host_only(target))
            && self
                .net
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .mitm_allowed_any(&[target])
    }

    /// Asks the guard about `r`; a request without a tag passes.
    pub(crate) fn guarded(&self, r: &GuardedRequest<'_>) -> Result<(), String> {
        if r.tag.is_empty() {
            return Ok(());
        }
        let guard = self.guard.read().unwrap_or_else(|e| e.into_inner()).clone();
        guard.map_or(Ok(()), |g| {
            catch_unwind(AssertUnwindSafe(|| g(r)))
                .unwrap_or_else(|_| Err("the request guard failed".to_owned()))
        })
    }

    /// Asks the guard about a tunnel a front end opens to `url`; `headers` hold its credentials.
    /// Whether every byte in it must be read.
    pub(crate) fn tunnel_guarded(&self, url: String, headers: &Headers) -> Result<bool, String> {
        let tag = proxy_tag(&headers.get("Proxy-Authorization")).unwrap_or_default();
        let ask = |url| {
            self.guarded(&GuardedRequest {
                tag: &tag,
                method: "CONNECT",
                url,
                headers: &Headers::new(),
                body: None,
            })
        };
        ask(url.clone())?;
        Ok(!url.contains("://") && ask(format!("tcp://{url}")).is_err())
    }

    /// Asks the guard about a request kage sends for `tag` itself.
    pub(crate) fn guard_direct(
        &self,
        tag: &str,
        method: &str,
        url: String,
        headers: &Headers,
        body: &[u8],
    ) -> Result<(), ReplayError> {
        self.guarded(&GuardedRequest {
            tag,
            method,
            url,
            headers,
            body: Some(body),
        })
        .map_err(|reason| ReplayError::Blocked { reason })
    }
}

/// The answer to a request refused when its head arrived.
pub(crate) fn refusal(why: String) -> FlowResponse {
    let mut h = Headers::new();
    h.set("Content-Type", "text/plain; charset=utf-8");
    h.set("Cache-Control", "no-store");
    FlowResponse::with_body(403, h, why.into_bytes())
}

/// Intercept, then the guard's word on what comes out of it.
pub(crate) struct GuardedIntercept {
    pub(crate) intercept: Arc<Intercept>,
    pub(crate) traffic: Weak<Traffic>,
}

impl GuardedIntercept {
    async fn request(&self, flow: &mut Flow) -> Verdict {
        if self.intercept.request(flow).await == Verdict::Drop {
            return Verdict::Drop;
        }
        let Some(t) = self.traffic.upgrade() else {
            return Verdict::Drop;
        };
        let tag = self.intercept.tag_of(flow);
        let r = &flow.request;
        let asked = t.guarded(&GuardedRequest {
            tag: &tag,
            method: &r.method,
            url: r.url.to_string(),
            headers: &r.header,
            body: Some(&r.body),
        });
        let Err(why) = asked else {
            return Verdict::Forward;
        };
        let e = FlowEdits::of(flow);
        e.dropped = Sides::REQ;
        e.lines.push(TraceLine {
            phase: PHASE_REQUEST.to_owned(),
            source_kind: SOURCE_KIND_GUARD.to_owned(),
            action: ACTION_DROP.to_owned(),
            outcome: OUTCOME_APPLIED.to_owned(),
            reason: why,
            ..TraceLine::default()
        });
        Verdict::Drop
    }
}

impl Breakpoint for GuardedIntercept {
    fn request<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a> {
        Box::pin(Self::request(self, flow))
    }

    fn response<'a>(&'a self, flow: &'a mut Flow) -> BreakpointFuture<'a> {
        self.intercept.response(flow)
    }

    fn websocket_message<'a>(
        &'a self,
        flow: &'a Flow,
        msg: &'a mut WsFrame,
    ) -> BreakpointFuture<'a> {
        self.intercept.websocket_message(flow, msg)
    }
}

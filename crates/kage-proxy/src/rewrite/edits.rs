//! What changed a flow on its way through the proxy: kept on the flow itself
//! ([`Flow::ext`]) from the first change until the exchange is recorded.

use std::sync::Arc;

use kage_engine::Flow;
use kage_query::Sides;
use kage_rewrite::{
    self as rewrite, FIELD_TARGET, OUTCOME_SKIPPED, PHASE_REQUEST, PHASE_RESPONSE, TraceLine,
};

use crate::rewrite::hooks::HookSet;
use crate::rewrite::mask::{Tainted, mask_request, mask_response};
use crate::rewrite::secrets::{CUT, Secrets, SharedSecrets};
use crate::store::{Changes, OtherVersion, RequestView, ResponseView, cut_to_length};

/// The rewrite rules and hooks in force at one time.
pub(crate) type RuleSets = (Option<Arc<rewrite::Set>>, Option<Arc<HookSet>>);

/// The edit log of one flow.
#[derive(Clone, Default)]
pub(crate) struct FlowEdits {
    /// The trace of rules, hooks and Intercept, in order.
    pub lines: Vec<TraceLine>,
    /// The rules and hooks that ran on the request; the same ones run on its response.
    pub sets: Option<RuleSets>,
    /// The head of the request as the client sent it, once it was changed.
    client_request: Option<RequestView>,
    /// The body the client sent, once it was replaced.
    client_body: Option<Vec<u8>>,
    /// The body the server sent, once it was replaced.
    server_body: Option<Vec<u8>>,
    /// Intercept, a rule or a hook changed the response.
    response_changed: bool,
    /// The fields of the request sensitive rules wrote; whoever changes them later, their
    /// values are not stored.
    pub tainted_request: Tainted,
    /// Those of the response the client gets.
    pub tainted_response: Tainted,
    /// What they wrote.
    pub secrets: Secrets,
    /// Told what they wrote: whoever replays the request.
    pub tell: Option<SharedSecrets>,
    /// What they wrote to the requests this one follows from, when kage follows a redirect: hidden
    /// in what was sent too.
    pub known: Secrets,
    /// A rule answered the request: the server never got it and sent no response.
    pub answered: bool,
    /// The side Intercept dropped.
    pub dropped: Sides,
}

impl FlowEdits {
    /// The log of `flow`, started when it has none.
    pub(crate) fn of(flow: &mut Flow) -> &mut Self {
        flow.ext.get_or_insert_default::<Self>()
    }

    pub(crate) fn learned(&mut self, secrets: Secrets) {
        if let Some(t) = &self.tell {
            t.lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone_from(&secrets);
        }
        self.secrets = secrets;
    }

    /// The request as the client sent it: its head, and its body if that was replaced.
    pub(crate) fn client_version(&self) -> Option<(&RequestView, Option<&[u8]>)> {
        let head = self.client_request.as_ref()?;
        Some((head, self.client_body.as_deref()))
    }
}

/// The trace line telling that the end of a body was not kept.
fn cut_line(phase: &str) -> TraceLine {
    TraceLine {
        phase: phase.to_owned(),
        outcome: OUTCOME_SKIPPED.to_owned(),
        reason: CUT.to_owned(),
        ..TraceLine::default()
    }
}

/// Hides `secrets` in a recorded answer; the trace tells what could not be kept.
pub(crate) fn hide_answer(
    secrets: &Secrets,
    head: &mut String,
    body: &mut Vec<u8>,
    lines: &mut Vec<TraceLine>,
) -> bool {
    let hid = secrets.hide_message(head, body);
    if hid.cut {
        lines.push(cut_line(PHASE_RESPONSE));
    }
    hid.any
}

/// Logs a change to the request of `flow`, whose head was `before`
/// ([`RequestView::as_it_stands`]) and whose body was `body`: whether there was one.
pub(crate) fn request_changed(flow: &mut Flow, before: RequestView, body: Vec<u8>) -> bool {
    let now = RequestView::as_it_stands(&flow.request);
    let new_body = body != flow.request.body;
    if !new_body && now.head == before.head && now.url == before.url {
        return false;
    }
    let e = FlowEdits::of(flow);
    // The first change saw what the client sent.
    e.client_request.get_or_insert(before);
    if new_body {
        e.client_body.get_or_insert(body);
    }
    true
}

/// Logs that the response of `flow` was changed; `body` is the one replaced, if it was.
pub(crate) fn response_changed(flow: &mut Flow, body: Option<Vec<u8>>) {
    let e = FlowEdits::of(flow);
    e.response_changed = true;
    if let Some(b) = body {
        e.server_body.get_or_insert(b);
    }
}

/// The request the server got, the response it gave and what was changed around them, taken
/// from `flow` once nothing changes it any more. A streamed body is recorded apart.
pub(crate) fn take_record(flow: &mut Flow) -> (RequestView, ResponseView, Changes) {
    let mut e = flow.ext.remove::<FlowEdits>().unwrap_or_default();
    hidden_record(flow, &mut e)
}

/// [`take_record`] of a flow that is only lent: a dropped one, or one whose body streams.
pub(crate) fn record(flow: &Flow) -> (RequestView, ResponseView, Changes) {
    let mut e = flow.ext.get::<FlowEdits>().cloned().unwrap_or_default();
    hidden_record(flow, &mut e)
}

/// [`record_of`], the values of sensitive rules hidden wherever else they are too. The request
/// as the client sent it stays: it did not get them from the rules.
fn hidden_record(flow: &Flow, e: &mut FlowEdits) -> (RequestView, ResponseView, Changes) {
    let (mut rq, mut rs, mut changes) = record_of(flow, e);
    let secrets = &e.secrets;
    if secrets.is_empty() {
        return (rq, rs, changes);
    }
    secrets.hide_lines(&mut changes.lines);
    if changes.original_request.is_some() {
        let as_before = rq.body.clone();
        let hid = secrets.hide_request(&mut rq);
        if hid.any {
            changes.masked = changes.masked.or(Sides::REQ);
        }
        if hid.cut {
            changes.lines.push(cut_line(PHASE_REQUEST));
        }
        // `None` says the client's is the same.
        if let Some(o) = &mut changes.original_request
            && rq.body != as_before
        {
            o.body.get_or_insert(as_before);
        }
    }
    if !e.known.is_empty() {
        let mut hid = e.known.hide_request(&mut rq).any;
        if let Some(o) = &mut changes.original_request {
            hid |= e.known.hide_text(&mut o.head);
            o.url = e.known.shown_url(&o.url);
            hid |= o.body.as_mut().is_some_and(|b| e.known.hide_in(b));
        }
        if hid {
            changes.masked = changes.masked.or(Sides::REQ);
        }
    }
    let as_before = rs.body.clone();
    let lines = &mut changes.lines;
    let mut echoed = hide_answer(secrets, &mut rs.head, &mut rs.body, lines);
    if let Some(o) = &mut changes.edited_response {
        let same = o.body.is_none();
        let mut body = o.body.take().unwrap_or(as_before);
        echoed |= hide_answer(secrets, &mut o.head, &mut body, lines);
        o.body = (!same || body != rs.body).then_some(body);
    }
    if echoed {
        changes.masked = changes.masked.or(Sides::RESP);
    }
    (rq, rs, changes)
}

/// Whether a sensitive rule chose where the request of `flow` goes.
pub(crate) fn target_hidden(flow: &Flow) -> bool {
    let e = flow.ext.get::<FlowEdits>();
    e.is_some_and(|e| e.tainted_request.contains(FIELD_TARGET))
}

fn record_of(flow: &Flow, e: &mut FlowEdits) -> (RequestView, ResponseView, Changes) {
    let mut rq = RequestView::sent(flow);
    let mut changes = Changes {
        lines: std::mem::take(&mut e.lines),
        dropped: e.dropped,
        ..Changes::default()
    };
    if let Some(client) = e.client_request.take() {
        let stands = RequestView::as_it_stands(&flow.request);
        let client_body = e.client_body.take();
        // A typed length may have cut the body on the wire.
        let body = client_body
            .or_else(|| (rq.body != flow.request.body).then(|| flow.request.body.clone()))
            .filter(|b| *b != rq.body);
        // Unless a later edit took the change back.
        if body.is_some() || stands.head != client.head || stands.url != client.url {
            if !e.tainted_request.is_empty() {
                mask_request(&mut rq, &e.tainted_request);
                changes.masked = Sides::REQ;
            }
            changes.original_request = Some(OtherVersion {
                method: client.method,
                url: client.url.map(|u| u.to_string()).unwrap_or_default(),
                head: client.head,
                body,
                ..OtherVersion::default()
            });
        }
    }
    let delivered = flow.response.as_ref().and_then(|r| r.body.as_ref());
    // What of it reaches the client.
    let got = flow.response.as_ref().map(|r| {
        let typed = r.keep_length && flow.request.proto.starts_with("HTTP/1");
        let typed = typed.then(|| r.header.get("Content-Length"));
        cut_to_length(r.body.as_deref().unwrap_or_default(), typed.as_deref())
    });
    let tainted = std::mem::take(&mut e.tainted_response);
    let edited = |body: Option<Vec<u8>>| {
        let mut v = ResponseView::delivered(flow);
        let same_body = body.is_none();
        v.body = body.unwrap_or_default();
        mask_response(&mut v, &tainted);
        OtherVersion {
            status: v.status,
            head: v.head,
            body: (!same_body || !v.body.is_empty()).then_some(v.body),
            ..OtherVersion::default()
        }
    };
    let masked = if tainted.is_empty() {
        changes.masked
    } else {
        changes.masked.or(Sides::RESP)
    };
    if e.answered {
        changes.dropped = changes.dropped.or(Sides::REQ);
        changes.edited_response = Some(edited(Some(got.unwrap_or_default().to_vec())));
        changes.masked = masked;
        return (rq, ResponseView::default(), changes);
    }
    let mut rs = ResponseView::received(flow);
    rs.body = e
        .server_body
        .take()
        .unwrap_or_else(|| delivered.cloned().unwrap_or_default());
    if e.response_changed && !e.dropped.has(Sides::RESP) {
        let body = got.filter(|b| delivered.is_some() && *b != rs.body);
        let body = body.map(<[u8]>::to_vec);
        changes.edited_response = Some(edited(body));
        changes.masked = masked;
    }
    (rq, rs, changes)
}

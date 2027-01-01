//! Ingests externally captured exchanges through the same
//! spill/blob/index/FTS path as proxy traffic.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use http::Uri;
use kage_engine::uri_hostname;
use kage_query::Sides;
use kage_query::url::template_path;
use kage_rewrite as rewrite;
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::error::{Error, RecordError, RecordStep, Result};
use crate::rewrite::edits::hide_answer;
use crate::rewrite::flow::write_trace;
use crate::rewrite::mask::MASK_PATH;
use crate::rewrite::secrets::Secrets;
use crate::rewrite::unmask::MaskedRequest;
use crate::store::evidence::Release;
use crate::store::fts_queue::FtsJob;
use crate::store::text_index::{BodyText, IndexText};
use crate::store::{
    Changes, ExchangeEvent, NewExchange, PreparedBody, RecordMeta, RecordTiming, RequestView,
    ResponseView, StoredBody, StoredFp, Traffic, head_header, unix_now, valid_header_name,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalExchange {
    pub method: String,
    pub url: String,
    pub status: i32,
    #[serde(rename = "requestHeaders", default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(rename = "requestBody", default)]
    pub request_body: String,
    #[serde(rename = "responseHeaders", default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(rename = "responseBody", default)]
    pub response_body: String,
}

/// One exchange with binary-safe bodies and ordered (possibly repeated) headers, for
/// [`Traffic::record_raw`].
#[derive(Debug, Clone, Default)]
pub struct RawExchange {
    pub method: String,
    pub url: String,
    pub status: i32,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Vec<u8>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Vec<u8>,
    /// `exchanges.origin` (`crate::origin`); empty records `api`.
    pub origin: String,
    /// Source tag the exchange is attributed to; empty if none.
    pub tag: String,
    /// The exchange this one was derived from; empty if none.
    pub parent_id: String,
    /// The request head exactly as sent (request line plus header lines). When set it is
    /// stored verbatim instead of one rebuilt from `request_headers`, and the exchange is
    /// recorded as observed: no method or header-name checks, status 0 kept, CR/LF/NUL in
    /// header names and values stored escaped (a raw replay may send or receive malformed
    /// messages on purpose).
    pub request_head_raw: Option<String>,
    /// HTTP version of the request (`HTTP/1.1`, `HTTP/2`, `HTTP/3`); empty derives from the
    /// request head's start line.
    pub proto: String,
    /// Time from sending the request to the response head, in microseconds; `None` records
    /// it as unknown.
    pub wait_us: Option<i64>,
    /// The request [`MaskedRequest::fill`] put values of sensitive rules into: they are not
    /// stored.
    pub written: Option<Arc<MaskedRequest>>,
    /// What sensitive rules wrote to the requests that led to this one, which a redirect may
    /// repeat: not stored either.
    pub known: Secrets,
    /// Its place in a gated Intruder release.
    pub release: Option<Release>,
}

/// The request head `head` with `target` in its first line.
fn with_target(head: &str, target: &str) -> String {
    let (line, fields) = head.split_once('\n').unwrap_or((head, ""));
    let method = line.split(' ').next().unwrap_or_default();
    let proto = line.rsplit(' ').next().unwrap_or_default();
    format!("{method} {target} {proto}\n{fields}")
}

/// The two messages of `e` as they are stored, without the values of sensitive rules, what was
/// changed in them and where they come from.
fn raw_record(
    mut e: RawExchange,
    fp: Option<StoredFp>,
) -> Result<(RequestView, ResponseView, Changes, RecordMeta)> {
    // Kept byte for byte like a proxied target (`http::Uri`), not normalized.
    let mut u = match e.url.parse::<Uri>() {
        Ok(u) if !uri_hostname(&u).is_empty() => u,
        _ => return Err(Error::InvalidUrl { url: e.url }),
    };
    // A raw replay records what was sent and received, malformed or not.
    let raw = e.request_head_raw.is_some();
    let trimmed_method = e.method.trim();
    let method = if trimmed_method.is_empty() {
        if !raw {
            return Err(Error::EmptyMethod { url: e.url });
        }
        head_safe(&e.method).into_owned()
    } else {
        trimmed_method.to_uppercase()
    };
    if !raw {
        if !valid_header_name(&method) {
            return Err(Error::InvalidMethod { method: e.method });
        }
        validate_external_headers(&e.request_headers)?;
        validate_external_headers(&e.response_headers)?;
    }
    let status = if e.status == 0 && !raw { 200 } else { e.status };
    let mut req_head = match e.request_head_raw.take() {
        Some(raw) => raw,
        None => format!(
            "{method} {} HTTP/1.1\n{}",
            rewrite::request_uri(&u),
            head_lines(&e.request_headers)
        ),
    };
    let mut resp_head = format!("HTTP {status}\n{}", head_lines(&e.response_headers));
    let mut secrets = std::mem::take(&mut e.known);
    if let Some(w) = &e.written {
        secrets = secrets.and(w.secrets());
    }
    let hidden_url = secrets.hide_url(&u);
    if let Some(hidden) = &hidden_url {
        req_head = with_target(&req_head, rewrite::request_uri(hidden));
        u = hidden.clone();
    }
    let raw_url = u.to_string();
    let changes = e.written.take().and_then(|w| {
        w.hide_sent(
            &mut req_head,
            &mut e.request_body,
            &mut resp_head,
            &mut e.response_body,
            (&method, &raw_url),
        )
    });
    let mut changes = changes.unwrap_or_default();
    // An Intruder row comes with its URL hidden.
    if hidden_url.is_some() || (!secrets.is_empty() && raw_url.contains(&MASK_PATH[1..])) {
        changes.masked = changes.masked.or(Sides::REQ);
    }
    if secrets.hide_message(&mut req_head, &mut e.request_body).any {
        changes.masked = changes.masked.or(Sides::REQ);
    }
    let lines = &mut changes.lines;
    if hide_answer(&secrets, &mut resp_head, &mut e.response_body, lines) {
        changes.masked = changes.masked.or(Sides::RESP);
    }
    let proto = if e.proto.trim().is_empty() {
        crate::store::head_proto(&req_head).to_owned()
    } else {
        e.proto.trim().to_owned()
    };
    let meta = RecordMeta {
        origin: if e.origin.is_empty() {
            crate::origin::API.to_owned()
        } else {
            e.origin
        },
        tag: e.tag,
        parent_id: e.parent_id,
        fp,
        proto: proto.clone(),
        timing: RecordTiming {
            wait_us: e.wait_us.unwrap_or(-1),
            ..RecordTiming::default()
        },
        release: e.release,
        ..RecordMeta::default()
    };
    let rq = RequestView {
        method,
        url: Some(u),
        proto,
        head: req_head,
        body: e.request_body,
    };
    let rs = ResponseView {
        status,
        head: resp_head,
        body: e.response_body,
    };
    Ok((rq, rs, changes, meta))
}

impl Traffic {
    /// Stores an externally captured exchange through the same spill/blob/index path as proxy traffic.
    pub fn record_external(&self, e: ExternalExchange) -> Result<()> {
        self.record_raw(RawExchange {
            method: e.method,
            url: e.url,
            status: e.status,
            request_headers: e.request_headers.into_iter().collect(),
            request_body: e.request_body.into_bytes(),
            response_headers: e.response_headers.into_iter().collect(),
            response_body: e.response_body.into_bytes(),
            ..RawExchange::default()
        })
        .map(drop)
    }

    /// Stores an exchange with binary bodies like [`Traffic::record_external`] and returns its id.
    pub fn record_raw(&self, e: RawExchange) -> Result<String> {
        self.record_raw_with_fp(e, None)
    }

    /// [`Traffic::record_raw`] for many exchanges in a row: the writer thread commits this one
    /// together with others, so the caller waits only while the queue is full. Readers see it at
    /// the id returned; when writing it fails, that is logged and the id names nothing.
    pub fn record_raw_queued(&self, e: RawExchange) -> Result<String> {
        let (rq, rs, changes, meta) = raw_record(e, None)?;
        Ok(self.queue_exchange(rq, rs, changes, meta, None, None))
    }

    /// [`Traffic::record_raw`], linking the exchange to the client fingerprint it was sent
    /// with.
    pub(crate) fn record_raw_with_fp(
        &self,
        e: RawExchange,
        fp: Option<StoredFp>,
    ) -> Result<String> {
        let (rq, rs, changes, meta) = raw_record(e, fp)?;
        let url = rq.url.as_ref();
        let raw_url = url.map(Uri::to_string).unwrap_or_default();
        let host = url
            .map(uri_hostname)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let tmpl = url.map(|u| template_path(u.path())).unwrap_or_default();
        let resp_ct = head_header(&rs.head, "Content-Type");

        // Hashing, compression and index text need no lock.
        let req_body = self.prepare_body(&rq.body, &head_header(&rq.head, "Content-Type"));
        let resp_body = self.prepare_body(&rs.body, &resp_ct);
        let trace = self.prepare_trace(&changes.lines);
        let others = self.prepare_others(&changes, &rq.body, &rs.body);
        let index = self.fts.then(|| {
            IndexText::new(
                &raw_url,
                &rq.head,
                Cow::Owned(BodyText::of(&rq.head, &rq.body)),
                &rs.head,
                Cow::Owned(BodyText::of(&rs.head, &rs.body)),
            )
        });

        let guard = self.wmu.lock().unwrap_or_else(|e| e.into_inner());
        // Taken under the lock: ids of one second sort in the order they are committed.
        let now = unix_now();
        let id = self.new_exchange_id(now);
        let req_body = self.adopt_body(req_body);
        let resp_body = self.adopt_body(resp_body);
        let marks = changes.marks();
        let row = NewExchange {
            id: &id,
            ts: now,
            host: &host,
            method: &rq.method,
            url_template: &tmpl,
            url: &raw_url,
            status: rs.status,
            content_type: &resp_ct,
            req_len: rq.body.len() as i64,
            resp_len: rs.body.len() as i64,
            req_head: &rq.head,
            req_body: &req_body,
            resp_head: &rs.head,
            resp_body: &resp_body,
            proto: &rq.proto,
            meta: &meta,
            index: index.as_ref(),
            marks,
        };
        let trace: Vec<_> = trace.into_iter().map(|b| self.adopt_body(b)).collect();
        match self.insert_one(&row, &changes, &trace, others) {
            Ok(job) => {
                drop(guard);
                self.index_later(job);
            }
            Err(err) => {
                error!(url = %raw_url, err = %err, "[traffic] failed to ingest external exchange");
                return Err(err.into());
            }
        }
        self.emit(ExchangeEvent {
            id: id.clone(),
            ts: now,
            tag: meta.tag,
            origin: meta.origin,
            parent_id: meta.parent_id,
            proto: rq.proto,
            host,
            method: rq.method,
            url: raw_url,
            url_template: tmpl,
            status: rs.status,
            content_type: resp_ct,
            resp_len: rs.body.len() as i64,
            rewritten: !marks.edited.is_empty(),
            edited: marks.edited,
            ..ExchangeEvent::default()
        });
        Ok(id)
    }

    /// Inserts one exchange in a transaction of its own (under the write lock).
    fn insert_one(
        &self,
        row: &NewExchange<'_>,
        changes: &Changes,
        trace: &[StoredBody<'_>],
        others: Vec<Option<PreparedBody<'_>>>,
    ) -> Result<Option<FtsJob>, RecordError> {
        let mut tx = self
            .db
            .begin()
            .map_err(RecordError::at(RecordStep::BeginTx))?;
        let job = self.insert_exchange(&mut tx, row)?;
        write_trace(&mut tx, row.id, &changes.lines, trace)?;
        self.write_others(&tx, row.id, changes, others)?;
        tx.commit().map_err(RecordError::at(RecordStep::Commit))?;
        Ok(job)
    }
}

fn validate_external_headers(h: &[(String, String)]) -> Result<()> {
    for (k, v) in h {
        if !valid_header_name(k) {
            return Err(Error::InvalidHeaderName { name: k.clone() });
        }
        if v.contains(['\r', '\n', '\0']) {
            return Err(Error::HeaderLineBreak { name: k.clone() });
        }
    }
    Ok(())
}

/// The head lines of `pairs`, names and order as given.
fn head_lines(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        for part in [&*head_safe(k), ": ", &*head_safe(v), "\n"] {
            out.push_str(part);
        }
    }
    out
}

/// `s` with CR, LF and NUL spelled `\r`, `\n`, `\0`: a stored head holds one header per line.
fn head_safe(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains(['\r', '\n', '\0']) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrafficOptions;

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kage-ext-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn raw_accepts_whitespace_and_empty_methods_and_emits_proto() {
        let dir = tmp_dir("raw-ws-proto");
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let mut evs = tr.subscribe();

        // Non-raw rejects whitespace-only method.
        let err = tr
            .record_raw(RawExchange {
                method: "\t".into(),
                url: "https://a.test/".into(),
                ..RawExchange::default()
            })
            .expect_err("non-raw whitespace method must fail");
        assert!(matches!(err, Error::EmptyMethod { .. }));

        // Raw accepts tab, form-feed, and empty methods, preserving head_safe(&method).
        for (m, expected) in [("\t", "\t"), ("\x0c", "\x0c"), ("", ""), ("\r\n", "\\r\\n")] {
            let id = tr
                .record_raw(RawExchange {
                    method: m.into(),
                    url: "https://a.test/ws".into(),
                    status: 200,
                    request_head_raw: Some(format!("{m} /ws HTTP/1.1\nHost: a.test\n")),
                    ..RawExchange::default()
                })
                .expect("raw whitespace/empty method must record");
            let meta = tr.meta(&id).expect("meta");
            assert_eq!(meta.method, expected);
            let ev = evs.try_recv().expect("event");
            assert_eq!(ev.id, id);
            assert_eq!(ev.method, expected);
        }

        // Explicit proto propagates to both SQLite and live ExchangeEvent.
        let id = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://a.test/h2".into(),
                status: 200,
                request_head_raw: Some("GET /h2 HTTP/2\nHost: a.test\n".into()),
                proto: "HTTP/2".into(),
                ..RawExchange::default()
            })
            .expect("record h2");
        assert_eq!(tr.meta(&id).expect("meta").proto, "HTTP/2");
        let ev = evs.try_recv().expect("h2 event");
        assert_eq!(ev.id, id);
        assert_eq!(ev.proto, "HTTP/2");

        // Derived proto from non-raw request head also populates ExchangeEvent.proto.
        let id_h1 = tr
            .record_raw(RawExchange {
                method: "GET".into(),
                url: "https://a.test/h1".into(),
                status: 200,
                ..RawExchange::default()
            })
            .expect("record h1");
        assert_eq!(tr.meta(&id_h1).expect("meta").proto, "HTTP/1.1");
        let ev_h1 = evs.try_recv().expect("h1 event");
        assert_eq!(ev_h1.id, id_h1);
        assert_eq!(ev_h1.proto, "HTTP/1.1");

        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_queued_exchange_does_not_wait_and_is_stored_like_a_direct_one() {
        let dir = tmp_dir("raw-queued");
        let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
        let sent = RawExchange {
            method: "POST".into(),
            url: "https://Shop.test:8443/cart/42?a=1".into(),
            status: 201,
            request_head_raw: Some("POST /cart/42?a=1 HTTP/2\nHost: Shop.test\n".into()),
            request_body: b"q=1".to_vec(),
            response_headers: vec![("Content-Type".into(), "text/html".into())],
            response_body: vec![b'x'; 300 * 1024],
            origin: crate::origin::INTRUDER.into(),
            tag: "t1".into(),
            parent_id: "parent".into(),
            wait_us: Some(7),
            ..RawExchange::default()
        };
        let direct = tr.record_raw(sent.clone()).expect("record");
        let mut events = tr.subscribe();

        let busy = tr.wmu.lock().unwrap_or_else(|e| e.into_inner());
        let queued = tr.record_raw_queued(sent).expect("queue");
        drop(busy);

        let like_direct = |id: &str| {
            let mut meta = tr.meta(id).expect("meta");
            let view = tr.scan_view(id, 1 << 20).expect("read").expect("recorded");
            (meta.id, meta.ts) = (String::new(), 0);
            let bodies = (view.req_body, view.resp_body);
            (format!("{meta:?}"), view.req_head, view.resp_head, bodies)
        };
        assert_eq!(like_direct(&queued), like_direct(&direct));
        assert_eq!(events.try_recv().expect("event").id, queued);

        let bad = RawExchange {
            url: "no url".into(),
            ..RawExchange::default()
        };
        let err = tr.record_raw_queued(bad).expect_err("refused at once");
        assert!(matches!(err, Error::InvalidUrl { .. }));
        tr.close().expect("close");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

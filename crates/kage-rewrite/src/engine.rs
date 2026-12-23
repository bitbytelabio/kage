//! One phase of rules applied to a request or a response, and the message types they rewrite.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;

use http::Uri;
use http::uri::{InvalidUriParts, Parts, PathAndQuery};
use kage_http::{BODY_DEPENDENT_HEADERS, canonical_key};
use regex::bytes::Regex;

use crate::rule::{
    ACTION_ADD_HEADER, ACTION_DELETE_HEADER, ACTION_REPLACE_BODY, ACTION_REPLACE_FIRST_LINE,
    ACTION_REPLACE_HEADER, ACTION_REPLACE_STATUS_LINE, ACTION_REPLACE_URL, ACTION_RESPOND,
    ACTION_SET_BODY, ACTION_SET_HEADER, ACTION_SET_METHOD, ACTION_SET_PATH_QUERY,
    ACTION_SET_STATUS, ACTION_SET_TARGET, CannedResponse, Class, CompiledAction, CompiledRule,
    MAX_BODY_SIZE, MAX_EXPANSION, PHASE_REQUEST, action_class, is_valid_token,
};
use crate::trace::{self, TraceLine};
use crate::{Set, body_allowed, parse_path_query};

/// Header map: canonical key to values. Values are bytes, kept as the proxy received them.
// Rules never depend on key order; the BTreeMap only fixes iteration for callers that need one.
pub type Header = BTreeMap<String, Vec<Vec<u8>>>;

/// The values of `key`, canonicalized first.
pub fn header_values<'h>(h: &'h Header, key: &str) -> &'h [Vec<u8>] {
    h.get(&canonical_key(key)).map_or(&[], Vec::as_slice)
}

/// The request target: path and query, `/` without them.
pub fn request_uri(u: &Uri) -> &str {
    u.path_and_query().map_or("/", PathAndQuery::as_str)
}

/// The host of `u` without the brackets of an IPv6 literal; empty without an authority.
pub(crate) fn hostname(u: &Uri) -> &str {
    let h = u.host().unwrap_or("");
    h.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(h)
}

/// `u` with its path and query replaced by `pq`; scheme and authority stay.
pub fn with_path_and_query(u: &Uri, pq: PathAndQuery) -> Result<Uri, InvalidUriParts> {
    let mut parts = u.clone().into_parts();
    parts.path_and_query = Some(pq);
    Uri::from_parts(parts)
}

/// The first value of `key`, empty when absent.
pub fn header_get<'h>(h: &'h Header, key: &str) -> &'h [u8] {
    header_values(h, key).first().map_or(&[], Vec::as_slice)
}

/// The request side of an exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// HTTP method.
    pub method: String,
    /// The request target as the proxy received it (default `/`).
    pub url: Uri,
    /// Request headers.
    pub header: Header,
    /// Request body.
    pub body: Vec<u8>,
}

/// The response side of an exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: i64,
    /// Response headers.
    pub header: Header,
    /// Response body.
    pub body: Vec<u8>,
}

/// Reports a body that must not be rewritten, from its Content-Type and body.
pub type IsBinary<'f> = &'f dyn Fn(&[u8], &[u8]) -> bool;

/// What one phase reads. The request phase rewrites `request`. The response
/// phase rewrites `response` and reads `request`, which must then be the request as it was sent
/// to the target.
#[derive(Default)]
pub struct Input<'f> {
    /// The request.
    pub request: Request,
    /// The response (response phase).
    pub response: Response,
    /// A response whose body is not in memory (SSE): rules that read or rewrite the response
    /// body are skipped, the others apply.
    pub stream: bool,
    /// `None`: [`kage_mime::is_binary`].
    pub is_binary: Option<IsBinary<'f>>,
    /// Whether the request URL is in the project scope; `None` without an active scope (no
    /// include rule), where no rule with a scope matcher matches.
    pub in_scope: Option<bool>,
}

/// The outcome of one phase. When `changed` is false, `request` and
/// `response` are the input's, untouched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyResult {
    /// The request after the phase.
    pub request: Request,
    /// The response after the phase.
    pub response: Response,
    /// At least one action applied.
    pub changed: bool,
    /// The trace, in order.
    pub lines: Vec<TraceLine>,
    /// Fields written by a sensitive action in this phase, as [`TraceLine::field`] names them
    /// ([`FIELD_TARGET`] for a changed scheme and authority): later hooks keep them HMAC-masked
    /// in the trace, and whoever stores the message leaves their values out. `None` when there
    /// are none.
    pub tainted: Option<BTreeSet<String>>,
    /// The values the sensitive actions of the rules that applied are configured with, without
    /// replacement templates.
    pub secrets: Vec<String>,
    /// Request phase: a `respond` action answered the request; the caller sends this response
    /// instead of contacting the target. Rules after the one that answered did not run.
    pub respond: Option<Response>,
}

const FIELD_METHOD: &str = "method";
const FIELD_URL: &str = "url";
const FIELD_BODY: &str = "body";
const FIELD_STATUS: &str = "status";
/// In [`ApplyResult::tainted`]: the answer a `respond` action gave.
pub const FIELD_RESPONSE: &str = "response";
/// In [`ApplyResult::tainted`]: the scheme and authority of the request, `Host` included.
pub const FIELD_TARGET: &str = "target";

/// The request and response the rules see.
struct State {
    req: Request,
    resp: Response,
}

/// One phase in progress.
struct Run<'s, 'f> {
    set: &'s Set,
    phase: &'s str,
    stream: bool,
    is_binary: Option<IsBinary<'f>>,
    in_scope: Option<bool>,
    st: State,
    /// Fields a sensitive action wrote.
    tainted: BTreeSet<String>,
    secrets: Vec<String>,
    /// Rules whose snapshot is already on a line.
    seen: HashSet<i64>,
    lines: Vec<TraceLine>,
    changed: bool,
    /// The response a `respond` action answered with; ends the phase.
    respond: Option<Response>,
}

impl Set {
    /// Runs the rules of one phase as a pipeline — each rule sees the output of
    /// the previous one. A rule is atomic: when one of its actions fails, or it panics, none of
    /// them applies and the message goes on unchanged by that rule.
    pub fn apply(&self, phase: &str, input: Input<'_>) -> ApplyResult {
        let Input {
            request,
            response,
            stream,
            is_binary,
            in_scope,
        } = input;
        if self.is_empty(phase) {
            return ApplyResult {
                request,
                response,
                ..ApplyResult::default()
            };
        }
        // A protocol upgrade (WebSocket handshake) is never rewritten.
        let upgrade = !header_values(&request.header, "Upgrade").is_empty();
        let mut x = Run {
            set: self,
            phase,
            stream,
            is_binary,
            in_scope,
            st: State {
                req: request,
                resp: response,
            },
            tainted: BTreeSet::new(),
            secrets: Vec::new(),
            seen: HashSet::new(),
            lines: Vec::new(),
            changed: false,
            respond: None,
        };
        for r in self.rules(phase) {
            if x.respond.is_some() {
                break;
            }
            x.apply_rule(r, upgrade);
        }
        // The trace keeps the body of the last body action of the phase only.
        let last = x
            .lines
            .iter()
            .rposition(|l| l.field == FIELD_BODY && l.outcome == trace::OUTCOME_APPLIED);
        for (i, l) in x.lines.iter_mut().enumerate() {
            if l.field == FIELD_BODY && Some(i) != last {
                l.after = Vec::new();
            }
        }
        // Unchanged: st is still the input, moved through untouched.
        ApplyResult {
            request: x.st.req,
            response: x.st.resp,
            changed: x.changed,
            lines: x.lines,
            tainted: (!x.tainted.is_empty()).then_some(x.tainted),
            secrets: x.secrets,
            respond: x.respond,
        }
    }
}

impl Run<'_, '_> {
    fn apply_rule(&mut self, r: &CompiledRule, upgrade: bool) {
        // A panic inside a rule (an `IsBinary` callback, a bug) cancels that rule only. Nothing of the rule is committed before its last step.
        if panic::catch_unwind(AssertUnwindSafe(|| self.apply_rule_inner(r, upgrade))).is_err() {
            self.fail(r, "", "", trace::ERR_CLASS_PANIC);
        }
    }

    fn apply_rule_inner(&mut self, r: &CompiledRule, upgrade: bool) {
        if !r.scope_matches(self.in_scope) || !r.match_head(&self.st.req, &self.st.resp) {
            return;
        }
        if upgrade {
            self.skip(r, trace::REASON_STREAM);
            return;
        }
        // A rule that cannot read or rewrite a body it needs is skipped whole, its header, URL
        // and status actions included.
        if let Some(reason) = self.ineligible(r) {
            self.skip(r, reason);
            return;
        }
        if !r.match_body(&self.st.req, &self.st.resp) {
            return;
        }
        if r.writes_connection_header(self.header()) {
            self.skip(r, trace::REASON_CONNECTION_HEADER);
            return;
        }
        let mut w = Work {
            x: self,
            ov: Overlay::default(),
            lines: Vec::new(),
            taint: Vec::new(),
        };
        for a in &r.actions {
            if let Err(class) = w.exec(a) {
                self.fail(r, &a.typ, &a.field(), class);
                return;
            }
        }
        let Work {
            ov, lines, taint, ..
        } = w;
        if lines.is_empty() {
            return;
        }
        self.commit(ov);
        self.changed = true;
        self.tainted.extend(taint);
        self.secrets
            .extend(r.actions.iter().filter_map(CompiledAction::secret));
        for l in lines {
            self.emit(r, l);
        }
    }

    fn skip(&mut self, r: &CompiledRule, reason: &str) {
        self.emit(
            r,
            TraceLine {
                outcome: trace::OUTCOME_SKIPPED.to_owned(),
                reason: reason.to_owned(),
                ..TraceLine::default()
            },
        );
    }

    fn fail(&mut self, r: &CompiledRule, action: &str, field: &str, class: &str) {
        self.set.record_error(r.id, class);
        self.emit(
            r,
            TraceLine {
                action: action.to_owned(),
                field: field.to_owned(),
                outcome: trace::OUTCOME_ERROR.to_owned(),
                reason: class.to_owned(),
                ..TraceLine::default()
            },
        );
    }

    fn emit(&mut self, r: &CompiledRule, mut l: TraceLine) {
        l.phase = self.phase.to_owned();
        l.rule_id = r.id;
        if self.seen.insert(r.id) {
            l.rule_snapshot.clone_from(&r.snapshot);
        }
        self.lines.push(l);
    }

    fn is_request_phase(&self) -> bool {
        self.phase == PHASE_REQUEST
    }

    /// The header of the message the phase rewrites.
    fn header(&self) -> &Header {
        if self.is_request_phase() {
            &self.st.req.header
        } else {
            &self.st.resp.header
        }
    }

    /// The body of the message the phase rewrites.
    fn body(&self) -> &[u8] {
        if self.is_request_phase() {
            &self.st.req.body
        } else {
            &self.st.resp.body
        }
    }

    /// Moves a rule's successful writes into the state.
    fn commit(&mut self, ov: Overlay) {
        if let Some(m) = ov.method {
            self.st.req.method = m;
        }
        if let Some(u) = ov.url {
            self.st.req.url = u;
        }
        if let Some(s) = ov.status {
            self.st.resp.status = s;
        }
        if let Some(c) = ov.respond {
            let mut header = Header::new();
            for (k, v) in &c.headers {
                header
                    .entry(canonical_key(k))
                    .or_default()
                    .push(v.as_bytes().to_vec());
            }
            self.respond = Some(Response {
                status: i64::from(c.status),
                header,
                body: c.body.clone(),
            });
        }
        let (header, body) = if self.is_request_phase() {
            (&mut self.st.req.header, &mut self.st.req.body)
        } else {
            (&mut self.st.resp.header, &mut self.st.resp.body)
        };
        if let Some(h) = ov.header {
            *header = h;
        }
        if let Some(b) = ov.body {
            *body = b;
        }
    }

    fn hash(&self, b: &[u8], secret: bool) -> String {
        if secret {
            self.set.fingerprint(b)
        } else {
            trace::sha256_hex(b)
        }
    }

    fn ineligible(&self, r: &CompiledRule) -> Option<&'static str> {
        if r.resp_body {
            if self.stream {
                return Some(trace::REASON_STREAM);
            }
            if self.st.req.method == "HEAD" || !body_allowed(self.st.resp.status) {
                return Some(trace::REASON_NO_BODY_ALLOWED);
            }
            if let Some(reason) = self.body_ineligible(&self.st.resp.header, &self.st.resp.body) {
                return Some(reason);
            }
        }
        if r.req_body {
            return self.body_ineligible(&self.st.req.header, &self.st.req.body);
        }
        None
    }

    fn body_ineligible(&self, h: &Header, body: &[u8]) -> Option<&'static str> {
        if body.len() > MAX_BODY_SIZE {
            return Some(trace::REASON_BODY_TOO_LARGE);
        }
        for raw in header_values(h, "Content-Encoding") {
            for tok in raw.split(|&b| b == b',') {
                let tok = tok.trim_ascii();
                if !tok.is_empty() && !tok.eq_ignore_ascii_case(b"identity") {
                    return Some(trace::REASON_CONTENT_ENCODING);
                }
            }
        }
        let content_type = header_get(h, "Content-Type");
        let binary = match self.is_binary {
            Some(f) => f(content_type, body),
            None => kage_mime::is_binary(content_type, body),
        };
        binary.then_some(trace::REASON_BINARY)
    }
}

impl CompiledRule {
    /// Whether the scope matcher accepts a message `in_scope` (`None`: no active scope, which
    /// neither `in` nor `out` matches).
    pub(crate) fn scope_matches(&self, in_scope: Option<bool>) -> bool {
        self.scope.is_none_or(|want| in_scope == Some(want))
    }

    /// Whether a header action targets a header the message lists in Connection —
    /// that header is hop-by-hop for this exchange.
    fn writes_connection_header(&self, h: &Header) -> bool {
        header_values(h, "Connection").iter().any(|v| {
            v.split(|&c| c == b',').any(|token| {
                let Ok(token) = str::from_utf8(token.trim_ascii()) else {
                    return false;
                };
                let name = canonical_key(token);
                !name.is_empty() && self.actions.iter().any(|a| a.name == name)
            })
        })
    }
}

impl CompiledAction {
    /// The trace field the action writes.
    pub(crate) fn field(&self) -> String {
        match action_class(&self.typ) {
            Class::Target if self.typ == ACTION_SET_METHOD => FIELD_METHOD.to_owned(),
            Class::Target => FIELD_URL.to_owned(),
            Class::DeleteHeader | Class::Header => format!("header:{}", self.name),
            Class::Body => FIELD_BODY.to_owned(),
            Class::Status => FIELD_STATUS.to_owned(),
            Class::Respond => FIELD_RESPONSE.to_owned(),
        }
    }
}

/// The writes of one rule over the run's state: only what a rule writes is held here, the rest
/// is read through from the run.
#[derive(Default)]
struct Overlay {
    method: Option<String>,
    url: Option<Uri>,
    /// The rule's own copy of the header of the message the phase rewrites.
    header: Option<Header>,
    body: Option<Vec<u8>>,
    status: Option<i64>,
    respond: Option<Arc<CannedResponse>>,
}

/// The copy one rule writes to; it replaces the run's state only when every action
/// succeeded.
struct Work<'w, 's, 'f> {
    x: &'w Run<'s, 'f>,
    ov: Overlay,
    lines: Vec<TraceLine>,
    taint: Vec<String>,
}

impl Work<'_, '_, '_> {
    fn method(&self) -> &str {
        self.ov.method.as_deref().unwrap_or(&self.x.st.req.method)
    }

    fn url(&self) -> &Uri {
        self.ov.url.as_ref().unwrap_or(&self.x.st.req.url)
    }

    fn header(&self) -> &Header {
        self.ov.header.as_ref().unwrap_or_else(|| self.x.header())
    }

    fn body(&self) -> &[u8] {
        self.ov.body.as_deref().unwrap_or_else(|| self.x.body())
    }

    /// The rule's own copy of the header it rewrites.
    fn header_mut(&mut self) -> &mut Header {
        let x = self.x;
        self.ov.header.get_or_insert_with(|| x.header().clone())
    }

    /// Applies one action to the copy; `Err` carries the error class. An action that
    /// changes nothing leaves no line.
    fn exec(&mut self, a: &CompiledAction) -> Result<(), &'static str> {
        match a.typ.as_str() {
            ACTION_SET_METHOD => {
                if self.method() != a.value {
                    let line =
                        self.note(a, Some(self.method().as_bytes()), Some(a.value.as_bytes()));
                    self.push(a, line);
                    self.ov.method = Some(a.value.clone());
                }
            }
            ACTION_SET_PATH_QUERY | ACTION_REPLACE_URL => {
                let before = request_uri(self.url());
                let after: Cow<'_, str> = match &a.re {
                    Some(re) if a.typ == ACTION_REPLACE_URL => {
                        let out = expand_replace(re, before.as_bytes(), &a.value)
                            .ok_or(trace::ERR_CLASS_EXPANSION)?;
                        // Matches of a valid UTF-8 text and a UTF-8 template stay valid UTF-8.
                        Cow::Owned(String::from_utf8_lossy(&out).into_owned())
                    }
                    _ => Cow::Borrowed(&a.value),
                };
                if after == before {
                    return Ok(());
                }
                // Checked again here: the result depends on the request.
                let pq = parse_path_query(&after).ok_or(trace::ERR_CLASS_INVALID_URL)?;
                let nu = with_path_and_query(self.url(), pq)
                    .map_err(|_| trace::ERR_CLASS_INVALID_URL)?;
                let line = self.note(
                    a,
                    Some(before.as_bytes()),
                    Some(request_uri(&nu).as_bytes()),
                );
                self.push(a, line);
                self.ov.url = Some(nu);
            }
            ACTION_REPLACE_FIRST_LINE => {
                let Some(re) = &a.re else {
                    return Ok(());
                };
                let before = format!("{} {} HTTP/1.1", self.method(), request_uri(self.url()));
                let out = expand_replace(re, before.as_bytes(), &a.value)
                    .ok_or(trace::ERR_CLASS_EXPANSION)?;
                if *out == *before.as_bytes() {
                    return Ok(());
                }
                // Checked here: the result depends on the request.
                let after = str::from_utf8(&out).map_err(|_| trace::ERR_CLASS_INVALID_URL)?;
                let mut parts = after.splitn(3, ' ');
                let (Some(method), Some(target), Some(version)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err(trace::ERR_CLASS_INVALID_URL);
                };
                if !is_valid_token(method) || method.eq_ignore_ascii_case("CONNECT") {
                    return Err(trace::ERR_CLASS_INVALID_URL);
                }
                if !version.starts_with("HTTP/")
                    || version.len() <= 5
                    || version
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    return Err(trace::ERR_CLASS_INVALID_URL);
                }
                let pq = parse_path_query(target).ok_or(trace::ERR_CLASS_INVALID_URL)?;
                let method_changed = method != self.method();
                let url_changed = pq.as_str() != request_uri(self.url());
                if !method_changed && !url_changed {
                    return Ok(());
                }
                let nu = if url_changed {
                    Some(
                        with_path_and_query(self.url(), pq)
                            .map_err(|_| trace::ERR_CLASS_INVALID_URL)?,
                    )
                } else {
                    None
                };
                let after = format!(
                    "{method} {} HTTP/1.1",
                    nu.as_ref()
                        .map_or_else(|| request_uri(self.url()), request_uri)
                );
                let line = self.note(a, Some(before.as_bytes()), Some(after.as_bytes()));
                self.push(a, line);
                if method_changed {
                    if a.sensitive && !self.tainted(FIELD_METHOD) {
                        self.taint.push(FIELD_METHOD.to_owned());
                    }
                    self.ov.method = Some(method.to_owned());
                }
                if let Some(nu) = nu {
                    self.ov.url = Some(nu);
                }
            }
            ACTION_SET_HEADER
            | ACTION_ADD_HEADER
            | ACTION_REPLACE_HEADER
            | ACTION_DELETE_HEADER => {
                let old = header_values(self.header(), &a.name);
                let next: Vec<Vec<u8>> = match (&a.re, a.typ.as_str()) {
                    (_, ACTION_SET_HEADER) => vec![a.value.as_bytes().to_vec()],
                    (_, ACTION_ADD_HEADER) => {
                        let mut next = old.to_vec();
                        next.push(a.value.as_bytes().to_vec());
                        next
                    }
                    (Some(re), ACTION_REPLACE_HEADER) => old
                        .iter()
                        .map(|v| expand_replace(re, v, &a.value).map(Cow::into_owned))
                        .collect::<Option<_>>()
                        .ok_or(trace::ERR_CLASS_EXPANSION)?,
                    _ => Vec::new(),
                };
                if old == next.as_slice() {
                    return Ok(());
                }
                let line = self.note(
                    a,
                    (!old.is_empty()).then(|| old.join(&b'\n')).as_deref(),
                    (!next.is_empty()).then(|| next.join(&b'\n')).as_deref(),
                );
                self.push(a, line);
                let name = a.name.clone();
                let h = self.header_mut();
                if next.is_empty() {
                    h.remove(&canonical_key(&name));
                } else {
                    h.insert(name, next);
                }
            }
            ACTION_SET_BODY | ACTION_REPLACE_BODY => {
                let next: Cow<'_, [u8]> = match &a.re {
                    Some(re) if a.typ == ACTION_REPLACE_BODY => {
                        expand_replace(re, self.body(), &a.value)
                            .ok_or(trace::ERR_CLASS_EXPANSION)?
                    }
                    _ => Cow::Borrowed(a.value.as_bytes()),
                };
                if self.body() == &*next {
                    return Ok(());
                }
                let line = self.note(a, Some(self.body()), Some(&next));
                let next = next.into_owned();
                self.push(a, line);
                self.ov.body = Some(next);
                let h = self.header_mut();
                for name in BODY_DEPENDENT_HEADERS {
                    h.remove(name);
                }
            }
            ACTION_SET_STATUS => {
                let old = self.ov.status.unwrap_or(self.x.st.resp.status);
                if old != a.status {
                    let line = self.note(
                        a,
                        Some(old.to_string().as_bytes()),
                        Some(a.value.as_bytes()),
                    );
                    self.push(a, line);
                    self.ov.status = Some(a.status);
                }
            }
            ACTION_REPLACE_STATUS_LINE => {
                let Some(re) = &a.re else {
                    return Ok(());
                };
                let old = self.ov.status.unwrap_or(self.x.st.resp.status);
                let reason = u16::try_from(old)
                    .ok()
                    .and_then(|s| http::StatusCode::from_u16(s).ok())
                    .and_then(|s| s.canonical_reason())
                    .unwrap_or_default();
                let before = format!("HTTP/1.1 {old} {reason}");
                let before = before.trim_end();
                let out = expand_replace(re, before.as_bytes(), &a.value)
                    .ok_or(trace::ERR_CLASS_EXPANSION)?;
                if *out == *before.as_bytes() {
                    return Ok(());
                }
                // Checked here like set_status at save time: the result depends on the response.
                let status = str::from_utf8(&out)
                    .ok()
                    .and_then(|s| s.split_ascii_whitespace().nth(1))
                    .and_then(|s| s.parse::<i64>().ok())
                    .filter(|n| (200..=599).contains(n) && body_allowed(*n))
                    .ok_or(trace::ERR_CLASS_INVALID_STATUS)?;
                if status != old {
                    let line = self.note(
                        a,
                        Some(old.to_string().as_bytes()),
                        Some(status.to_string().as_bytes()),
                    );
                    self.push(a, line);
                    self.ov.status = Some(status);
                }
            }
            ACTION_SET_TARGET => {
                let Some((scheme, authority)) = &a.target else {
                    return Ok(());
                };
                let url = self.url();
                if url.scheme() == Some(scheme) && url.authority() == Some(authority) {
                    return Ok(());
                }
                let before = match (url.scheme_str(), url.authority()) {
                    (Some(s), Some(au)) => format!("{s}://{au}"),
                    _ => String::new(),
                };
                let mut parts = Parts::default();
                parts.scheme = Some(scheme.clone());
                parts.authority = Some(authority.clone());
                parts.path_and_query = Some(
                    url.path_and_query()
                        .cloned()
                        .unwrap_or_else(|| PathAndQuery::from_static("/")),
                );
                let nu = Uri::from_parts(parts).map_err(|_| trace::ERR_CLASS_INVALID_URL)?;
                let line = self.note(
                    a,
                    (!before.is_empty()).then_some(before.as_bytes()),
                    Some(a.value.as_bytes()),
                );
                self.push(a, line);
                self.ov.url = Some(nu);
                // Host follows the new authority.
                let host = authority.as_str().as_bytes().to_vec();
                self.header_mut().insert(canonical_key("host"), vec![host]);
            }
            ACTION_RESPOND => {
                let Some(c) = &a.respond else {
                    return Ok(());
                };
                let line = self.note(a, None, Some(c.status.to_string().as_bytes()));
                self.push(a, line);
                self.ov.respond = Some(Arc::clone(c));
            }
            _ => {}
        }
        Ok(())
    }

    /// The line of an applied action. A sensitive action leaves neither its value nor a
    /// plain hash of it, and neither does any later action on the same field in the phase: the
    /// taint follows the field, not the value. `None` is a value the field did not have.
    fn note(&self, a: &CompiledAction, before: Option<&[u8]>, after: Option<&[u8]>) -> TraceLine {
        let field = a.field();
        // A first line holds the method too.
        let tainted = self.tainted(taint_of(a, &field))
            || (a.typ == ACTION_REPLACE_FIRST_LINE && self.tainted(FIELD_METHOD));
        let secret = tainted || a.sensitive;
        let mut l = TraceLine {
            action: a.typ.clone(),
            outcome: trace::OUTCOME_APPLIED.to_owned(),
            ..TraceLine::default()
        };
        if let Some(before) = before {
            l.before_hash = self.x.hash(before, tainted);
        }
        if let Some(after) = after {
            l.after_hash = self.x.hash(after, secret);
            if !secret {
                l.after = after.to_vec();
            }
        }
        l.field = field;
        l
    }

    /// Records the line of `note` and the taint a sensitive action leaves on its field.
    fn push(&mut self, a: &CompiledAction, line: TraceLine) {
        let field = taint_of(a, &line.field);
        if a.sensitive && !self.tainted(field) {
            self.taint.push(field.to_owned());
        }
        self.lines.push(line);
    }

    /// Whether a sensitive action of the phase (an earlier rule's or this one's) wrote `field`.
    fn tainted(&self, field: &str) -> bool {
        self.x.tainted.contains(field) || self.taint.iter().any(|f| f == field)
    }
}

/// What `a`, whose trace field is `field`, taints when it is sensitive.
fn taint_of<'a>(a: &CompiledAction, field: &'a str) -> &'a str {
    if a.typ == ACTION_SET_TARGET {
        FIELD_TARGET
    } else {
        field
    }
}

/// `Regex::replace_all` bounded by `MAX_EXPANSION`. It returns `src` itself when
/// nothing matches, and `None` past the limit before allocating past `MAX_EXPANSION`.
pub(crate) fn expand_replace<'src>(
    re: &Regex,
    src: &'src [u8],
    template: &str,
) -> Option<Cow<'src, [u8]>> {
    let mut caps = re.captures_iter(src).peekable();
    if caps.peek().is_none() {
        return Some(Cow::Borrowed(src));
    }
    let mut dst = Vec::new();
    let mut last = 0;
    let tmpl = template.as_bytes();
    for c in caps {
        let m = c.get(0).expect("group 0 is the whole match");
        let prefix = &src[last..m.start()];
        if dst.len().saturating_add(prefix.len()) > MAX_EXPANSION {
            return None;
        }
        dst.extend_from_slice(prefix);
        if !expand_template_bounded(&c, tmpl, &mut dst, MAX_EXPANSION) {
            return None;
        }
        last = m.end();
    }
    let tail = &src[last..];
    if dst.len().saturating_add(tail.len()) > MAX_EXPANSION {
        return None;
    }
    dst.extend_from_slice(tail);
    Some(Cow::Owned(dst))
}

fn push_bounded(dst: &mut Vec<u8>, piece: &[u8], limit: usize) -> bool {
    if dst.len().saturating_add(piece.len()) > limit {
        return false;
    }
    dst.extend_from_slice(piece);
    true
}

/// Expands regex replacement syntax (`$$`, `$N`, `$name`, `${N}`, `${name}`) into `dst`,
/// aborting immediately with `false` as soon as `dst.len()` would exceed `limit`.
fn expand_template_bounded(
    caps: &regex::bytes::Captures<'_>,
    tmpl: &[u8],
    dst: &mut Vec<u8>,
    limit: usize,
) -> bool {
    let mut i = 0;
    while i < tmpl.len() {
        let Some(rel) = tmpl[i..].iter().position(|&b| b == b'$') else {
            return push_bounded(dst, &tmpl[i..], limit);
        };
        if !push_bounded(dst, &tmpl[i..i + rel], limit) {
            return false;
        }
        i += rel + 1;
        if i >= tmpl.len() {
            return push_bounded(dst, b"$", limit);
        }
        match tmpl[i] {
            b'$' => {
                if !push_bounded(dst, b"$", limit) {
                    return false;
                }
                i += 1;
            }
            b'{' => {
                let start = i + 1;
                if let Some(rel_end) = tmpl[start..].iter().position(|&b| b == b'}') {
                    let name = &tmpl[start..start + rel_end];
                    i = start + rel_end + 1;
                    if let Some(m) = resolve_capture_bytes(caps, name)
                        && !push_bounded(dst, m, limit)
                    {
                        return false;
                    }
                } else {
                    if !push_bounded(dst, b"${", limit) {
                        return false;
                    }
                    i = start;
                }
            }
            b if b.is_ascii_alphanumeric() || b == b'_' => {
                let start = i;
                while i < tmpl.len() && (tmpl[i].is_ascii_alphanumeric() || tmpl[i] == b'_') {
                    i += 1;
                }
                let name = &tmpl[start..i];
                if let Some(m) = resolve_capture_bytes(caps, name)
                    && !push_bounded(dst, m, limit)
                {
                    return false;
                }
            }
            other => {
                if !push_bounded(dst, &[b'$', other], limit) {
                    return false;
                }
                i += 1;
            }
        }
    }
    true
}

fn resolve_capture_bytes<'t>(caps: &regex::bytes::Captures<'t>, name: &[u8]) -> Option<&'t [u8]> {
    let s = std::str::from_utf8(name).ok()?;
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        let idx: usize = s.parse().ok()?;
        caps.get(idx).map(|m| m.as_bytes())
    } else {
        caps.name(s).map(|m| m.as_bytes())
    }
}

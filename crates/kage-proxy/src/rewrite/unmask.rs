//! New requests built from an exchange a sensitive rule wrote to. What it wrote is not stored, so
//! they start from what the client sent, and [`MASK`] left in one is replaced: by the client's
//! value of the same field, or, in a raw request to where the rules in force send the exchange,
//! by what they write there.

use std::fmt;
use std::sync::Arc;

use http::Uri;
use http::uri::{Parts, PathAndQuery};
use kage_engine::uri_host_port;
use kage_http::canonical_key;
use kage_query::Sides;
use kage_rewrite::{Header, Input, PHASE_REQUEST, Request, Response, TraceLine, header_values};

use crate::error::{Error, Result};
use crate::export::snippet::raw_h1;
use crate::repeater::{ReplayHeader, ReplayRequest};
use crate::rewrite::edits::hide_answer;
use crate::rewrite::flow::in_scope;
use crate::rewrite::holes;
use crate::rewrite::mask::{MASK, MASK_HOST, MASK_PATH};
use crate::rewrite::secrets::{Before, MIN_HIDDEN, Secrets};
use crate::store::evidence::ScanView;
use crate::store::sqlite_pool::DbError;
use crate::store::{BodySide, Changes, ExchangeParts, OtherVersion, Traffic, Version};

/// A header field whose stored value holds [`MASK`].
struct MaskedField {
    name: String,
    /// Its values as stored.
    stored: Vec<String>,
    /// The client's; empty when it sent none.
    client: Vec<String>,
    /// What the rules in force write there; `None` when none of them does.
    ruled: Option<Vec<String>>,
}

impl MaskedField {
    /// What replaces the field in a request sent past the rules.
    fn values(&self, rules: bool) -> &[String] {
        match &self.ruled {
            Some(v) if rules => v,
            _ => &self.client,
        }
    }
}

/// The request of an exchange with values of sensitive rules masked, as new requests are built
/// from it.
pub struct MaskedRequest {
    /// As the client sent it.
    client: ExchangeParts,
    client_body: Vec<u8>,
    /// As stored: where it went.
    url: String,
    method: String,
    body: Vec<u8>,
    fields: Vec<MaskedField>,
    /// The body the rules in force make, when a sensitive one writes it.
    ruled_body: Option<Vec<u8>>,
    /// Where the rules in force send it: what they write goes nowhere else.
    ruled_origin: Option<Origin>,
    secrets: Secrets,
    /// The trace of the sensitive rules that wrote `fields` and `ruled_body`.
    lines: Vec<TraceLine>,
}

impl fmt::Debug for MaskedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaskedRequest")
            .field("url", &self.client.meta.url)
            .finish_non_exhaustive()
    }
}

/// Lowercase scheme and host, and the port.
type Origin = (String, String, u16);

fn origin_of(url: &str) -> Option<Origin> {
    let u: Uri = url.trim().parse().ok()?;
    let scheme = u.scheme_str()?.to_ascii_lowercase();
    let default = if matches!(scheme.as_str(), "https" | "wss") {
        443
    } else {
        80
    };
    let host = u.host()?.to_ascii_lowercase();
    Some((scheme, host, u.port_u16().unwrap_or(default)))
}

fn holds(b: &[u8], what: &str) -> bool {
    memchr::memmem::find(b, what.as_bytes()).is_some()
}

/// Why a request with a placeholder in its body is not sent.
const NO_BODY_VALUE: &str = "the body holds <sensitive>, which stands for a value the parent exchange does not show, and which value belongs there is not clear (all of the body was hidden, a rule or hook added the field, or placeholders were moved). Nothing was sent: write the value yourself, send the parent's body as it is, or leave the field out";

/// Why a request with a placeholder in its URL is not sent.
const NO_URL_VALUE: &str = "the URL holds %3Csensitive%3E, which stands for a value a redirect or a script put there and the parent exchange does not show. Nothing was sent: write the URL without it, or replay the exchange that led there and follow its redirect";

/// `text` with [`MASK`] for `v`. A short one only where it stands alone: `1` is no part of
/// `2100`, `1.5` or `a-1`.
fn replaced(text: &str, v: &str) -> Option<String> {
    let mut out = String::new();
    let mut done = 0;
    for (at, _) in text.match_indices(v) {
        let (before, after) = (&text[..at], &text[at + v.len()..]);
        let touches = |mut c: std::iter::Take<&mut dyn Iterator<Item = char>>| {
            let near = c.next().unwrap_or(' ');
            let next = c.next().unwrap_or(' ');
            near.is_alphanumeric() || ("._-:,/".contains(near) && next.is_alphanumeric())
        };
        let part = touches((&mut before.chars().rev() as &mut dyn Iterator<Item = char>).take(2))
            || touches((&mut after.chars() as &mut dyn Iterator<Item = char>).take(2));
        if v.is_empty() || (v.len() < MIN_HIDDEN && part) {
            continue;
        }
        out.push_str(&text[done..at]);
        out.push_str(MASK);
        done = at + v.len();
    }
    (done > 0).then(|| out + &text[done..])
}

fn fields_of(head: &str) -> impl Iterator<Item = (&str, &str)> {
    let fields = head.lines().skip(1).filter_map(|l| l.split_once(':'));
    fields.map(|(n, v)| (n.trim(), v.trim()))
}

fn values_of(head: &str, name: &str) -> Vec<String> {
    let named = fields_of(head).filter(|(n, _)| n.eq_ignore_ascii_case(name));
    named.map(|(_, v)| v.to_owned()).collect()
}

impl Traffic {
    /// The version of exchange `id` that new requests start from: `version`, but what the client
    /// sent when a sensitive rule wrote to the request.
    pub fn request_version(&self, id: &str, version: Version) -> Result<Version> {
        let masked = self.meta(id)?.masked.has(Sides::REQ);
        Ok(if masked { Version::Original } else { version })
    }

    /// [`Traffic::scan_view`] with the request new ones start from
    /// ([`Traffic::request_version`]). Of a stream it has the handshake alone, no messages.
    pub fn base_view(&self, id: &str, max_body: usize) -> Result<Option<ScanView>> {
        let Some((mut view, stream)) = self.stored_view(id, max_body)? else {
            return Ok(None);
        };
        view.truncated |= stream;
        let version = self.request_version(id, Version::Wire)?;
        if version == Version::Original {
            let p = self.exchange_parts_at(id, version)?;
            let body = self.read_body_at(id, BodySide::Req, version, false, 0, max_body as u64)?;
            view.url = p.meta.url;
            view.method = p.meta.method;
            view.url_template = p.meta.url_template;
            view.req_head = p.req_head;
            view.req_body = body.data;
        }
        Ok(Some(view))
    }

    /// The request of exchange `id` when values of sensitive rules are masked in it; `None` when
    /// none are, or there is no such exchange. With `rules`, the rules in force run on what the
    /// client sent for [`MaskedRequest::fill`].
    pub fn masked_request(&self, id: &str, rules: bool) -> Result<Option<Arc<MaskedRequest>>> {
        if id.is_empty() {
            return Ok(None);
        }
        let stored = match self.exchange_parts(id) {
            Ok(p) => p,
            Err(Error::Db(DbError::NoRows)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !stored.meta.masked.has(Sides::REQ) {
            return Ok(None);
        }
        let read = |v| Ok::<_, Error>(self.read_body_at(id, BodySide::Req, v, false, 0, 0)?.data);
        let client = self.exchange_parts_at(id, Version::Original)?;
        let mut fields: Vec<MaskedField> = Vec::new();
        for (name, value) in fields_of(&stored.req_head) {
            let known = fields.iter().any(|f| f.name.eq_ignore_ascii_case(name));
            if known || !(value.contains(MASK) || value == MASK_HOST) {
                continue;
            }
            fields.push(MaskedField {
                name: name.to_owned(),
                stored: values_of(&stored.req_head, name),
                client: values_of(&client.req_head, name),
                ruled: None,
            });
        }
        let mut m = MaskedRequest {
            client_body: read(Version::Original)?,
            client,
            url: stored.meta.url,
            method: stored.meta.method,
            body: read(Version::Wire)?,
            fields,
            ruled_body: None,
            ruled_origin: None,
            secrets: Secrets::default(),
            lines: Vec::new(),
        };
        if rules {
            m.run_rules(self);
        }
        Ok(Some(Arc::new(m)))
    }

    /// Replaces what stands for values of sensitive rules in `req` by what the client sent in the
    /// parent exchange, and names it in [`ReplayRequest::put_back`]. Only fields that are masked
    /// there and still hold the placeholder: the rest is the caller's. The headers and the body
    /// of a raw request are left for the send, which knows what the rules write there. An error
    /// when the body holds a placeholder nobody can tell the value of. Reads the store.
    pub fn put_back(&self, req: &mut ReplayRequest) -> Result<()> {
        if let Some(m) = self.masked_request(&req.parent_id, false)? {
            m.put_back(req)
                .map_err(|reason| Error::Placeholder { reason })?;
        }
        Ok(())
    }
}

impl MaskedRequest {
    fn run_rules(&mut self, t: &Traffic) {
        let Some(set) = t.rewrite_rules().filter(|s| !s.is_empty(PHASE_REQUEST)) else {
            return;
        };
        let Ok(url) = self.client.meta.url.parse::<Uri>() else {
            return;
        };
        let mut header = Header::new();
        for (n, v) in fields_of(&self.client.req_head) {
            let values: &mut Vec<Vec<u8>> = header.entry(canonical_key(n)).or_default();
            values.push(v.as_bytes().to_vec());
        }
        let request = Request {
            method: self.client.meta.method.clone(),
            url,
            header,
            body: self.client_body.clone(),
        };
        let r = set.apply(
            PHASE_REQUEST,
            Input {
                request: request.clone(),
                response: Response::default(),
                stream: false,
                is_binary: None,
                in_scope: in_scope(t, || self.client.meta.url.clone()),
            },
        );
        self.secrets.learn(&r, true, &Before::request(&request));
        self.ruled_origin = origin_of(&r.request.url.to_string());
        let mut written = Vec::new();
        for field in r.tainted.iter().flatten() {
            if field == "body" {
                self.ruled_body = Some(r.request.body.clone());
                written.push(field);
            }
            let Some(name) = field.strip_prefix("header:") else {
                continue;
            };
            let f = self.fields.iter_mut();
            for f in f.filter(|f| f.name.eq_ignore_ascii_case(name)) {
                let values = header_values(&r.request.header, name).iter();
                let text = |v: &Vec<u8>| String::from_utf8_lossy(v).into_owned();
                f.ruled = Some(values.map(text).collect());
                written.push(field);
            }
        }
        let lines = r.lines.iter().filter(|l| written.contains(&&l.field));
        self.lines = lines.cloned().collect();
    }

    /// Where the client sent it.
    pub fn url(&self) -> &str {
        &self.client.meta.url
    }

    /// The request to edit and send past the rules, as raw HTTP/1.1 (Latin-1: one char per
    /// byte): what the client sent, with [`MASK`] in the headers sensitive rules write, for
    /// [`MaskedRequest::fill`] to replace.
    pub fn raw_h1(&self) -> Result<String> {
        raw_h1(&self.head(), &self.client.meta, &self.client_body)
    }

    /// The head of [`MaskedRequest::raw_h1`] as a stored one: the request line, then a
    /// `Name: value` line per field.
    pub fn head(&self) -> String {
        let mut head = String::new();
        let mut shown: Vec<&str> = Vec::new();
        let masked = |f: &&MaskedField| f.stored.iter().all(|v| v == MASK);
        for (i, line) in self.client.req_head.lines().enumerate() {
            let name = line.split(':').next().unwrap_or_default().trim();
            let f = self.fields.iter().filter(masked);
            let f = f
                .filter(|_| i > 0)
                .find(|f| f.name.eq_ignore_ascii_case(name));
            match f {
                Some(f) if shown.contains(&f.name.as_str()) => continue,
                Some(f) => {
                    shown.push(&f.name);
                    head.push_str(&format!("{name}: {MASK}"));
                }
                None => head.push_str(line),
            }
            head.push('\n');
        }
        for f in self.fields.iter().filter(masked) {
            if !shown.contains(&f.name.as_str()) {
                head.push_str(&format!("{}: {MASK}\n", f.name));
            }
        }
        head
    }

    /// [`MASK`] in the masked headers and the body of the raw HTTP/1 request `raw`, every
    /// pipelined one, replaced for a send to the URL `to`: by what the rules in force write there
    /// when that is where they send the exchange, else by what the client sent. An error when a
    /// placeholder in the body stands for no value that can be told. Record what was sent with
    /// [`RawExchange::written`](crate::RawExchange::written).
    pub fn fill(&self, raw: Vec<u8>, to: &str) -> Result<Vec<u8>, String> {
        self.fill_raw(raw, to, &mut Vec::new())
    }

    /// [`MaskedRequest::fill`], adding the names of the fields to `put_back`.
    pub fn fill_raw(
        &self,
        raw: Vec<u8>,
        to: &str,
        put_back: &mut Vec<String>,
    ) -> Result<Vec<u8>, String> {
        let line = raw.split(|&b| b == b'\n').next().unwrap_or_default();
        self.told_url(&String::from_utf8_lossy(line))?;
        if !holds(&raw, MASK) && !holds(&raw, MASK_HOST) {
            return Ok(raw);
        }
        let rules = self.ruled_origin.is_some() && origin_of(to) == self.ruled_origin;
        let head_end = kage_wire::http1::split_message(&raw).map_or(raw.len(), |m| m.2);
        let (head, body) = raw.split_at(head_end);
        // A request smuggled in the body has fields of its own.
        let lines = self.fill_lines(body, rules, put_back);
        let ruled = self.ruled_body.as_deref().filter(|_| rules);
        let new_body = match self.body_back(&lines, ruled)? {
            Some(b) => {
                note(put_back, "body".to_owned());
                b
            }
            None => lines,
        };
        let mut head = self.fill_lines(head, rules, put_back);
        if new_body.len() != body.len() {
            head = with_length(&head, body.len(), new_body.len());
        }
        head.extend_from_slice(&new_body);
        Ok(head)
    }

    /// `given`, made from the stored body, with what stands behind its placeholders: `ruled` of a
    /// body a rule made, else the client's. `None` when its placeholders are the caller's own.
    fn body_back(&self, given: &[u8], ruled: Option<&[u8]>) -> Result<Option<Vec<u8>>, String> {
        if self.body == self.client_body || !holds(&self.body, MASK) || !holds(given, MASK) {
            return Ok(None);
        }
        let real = ruled.unwrap_or(&self.client_body);
        holes::put_back(given, &self.body, real, MASK.as_bytes())
            .map(Some)
            .ok_or_else(|| NO_BODY_VALUE.to_owned())
    }

    /// `b`, a request or an answer of a send that was filled in, without what the rules write;
    /// `None` when it holds nothing of it.
    pub fn hide(&self, b: &[u8]) -> Option<Vec<u8>> {
        let fields = self.hide_fields(b);
        let hidden = self.secrets.hide(fields.as_deref().unwrap_or(b));
        hidden.or(fields)
    }

    /// [`MaskedRequest::hide`] of a text.
    pub fn hide_text(&self, text: String) -> String {
        match self.hide(text.as_bytes()) {
            Some(h) => String::from_utf8_lossy(&h).into_owned(),
            None => text,
        }
    }

    /// Hides what the rules write to a header field in the lines of that field, however short.
    fn hide_fields(&self, b: &[u8]) -> Option<Vec<u8>> {
        let mut out: Option<Vec<u8>> = None;
        let mut at = 0;
        for line in b.split_inclusive(|&c| c == b'\n') {
            if line.trim_ascii().is_empty() {
                break;
            }
            let text = String::from_utf8_lossy(line);
            let hidden = text.split_once(':').and_then(|(name, value)| {
                let mut f = self.fields.iter();
                let f = f.find(|f| f.name.eq_ignore_ascii_case(name.trim()))?;
                let mut ruled = f.ruled.as_ref()?.iter();
                let value = ruled.find_map(|v| replaced(value, v))?;
                Some(format!("{name}:{value}"))
            });
            if let Some(h) = hidden {
                let out = out.get_or_insert_with(|| b[..at].to_vec());
                out.extend_from_slice(h.as_bytes());
            } else if let Some(out) = &mut out {
                out.extend_from_slice(line);
            }
            at += line.len();
        }
        if let Some(out) = &mut out {
            out.extend_from_slice(&b[at..]);
        }
        out
    }

    pub(crate) fn secrets(&self) -> &Secrets {
        &self.secrets
    }

    /// The header lines of `b` with the placeholders of the masked ones replaced.
    fn fill_lines(&self, b: &[u8], rules: bool, put_back: &mut Vec<String>) -> Vec<u8> {
        let mut out = Vec::with_capacity(b.len());
        // The field the lines before wrote whole: its other placeholder lines go.
        let mut whole: Option<&str> = None;
        for line in b.split_inclusive(|&c| c == b'\n') {
            let text = String::from_utf8_lossy(line);
            let end = &text[text.trim_end_matches(['\r', '\n']).len()..];
            let field = text.split_once(':').and_then(|(n, v)| {
                let mut f = self.fields.iter();
                let f = f.find(|f| f.name.eq_ignore_ascii_case(n.trim()))?;
                Some((n, v.trim(), f))
            });
            let Some((name, value, f)) = field else {
                if end == text {
                    whole = None;
                }
                out.extend_from_slice(line);
                continue;
            };
            match self.fill_field(f, value, rules) {
                None => out.extend_from_slice(line),
                Some(_) if whole == Some(f.name.as_str()) => {}
                Some(values) => {
                    note(put_back, format!("header {}", f.name));
                    if f.stored.iter().any(|s| s == value) {
                        whole = Some(&f.name);
                    }
                    for v in values {
                        out.extend_from_slice(format!("{name}: {v}{end}").as_bytes());
                    }
                }
            }
        }
        out
    }

    /// What `value` of masked field `f` becomes; `None` when it is the caller's own.
    fn fill_field(&self, f: &MaskedField, value: &str, rules: bool) -> Option<Vec<String>> {
        if f.stored
            .iter()
            .any(|s| s == value && (s.contains(MASK) || s == MASK_HOST))
        {
            return Some(f.values(rules).to_vec());
        }
        // Something was added to it, as a scan does.
        value.contains(MASK).then(|| {
            let v = f.values(rules).first().map_or("", String::as_str);
            let schemed = holes::after_scheme(value, v, MASK);
            vec![schemed.unwrap_or_else(|| value.replace(MASK, v))]
        })
    }

    pub(crate) fn put_back(&self, req: &mut ReplayRequest) -> Result<(), String> {
        let mut done = std::mem::take(&mut req.put_back);
        if let Some(url) = self.put_back_url(&req.url, &mut done) {
            req.url = url;
        }
        self.told_url(&req.url)?;
        if let Some(raw) = &mut req.raw {
            self.put_back_line(raw, &mut done);
            req.put_back = done;
            return Ok(());
        }
        if req.method == MASK && self.method == MASK {
            req.method.clone_from(&self.client.meta.method);
            note(&mut done, "method".to_owned());
        }
        if let Some(body) = self.body_back(&req.body, None)? {
            req.body = body;
            note(&mut done, "body".to_owned());
        }
        let own_host = req.url.parse::<Uri>().ok();
        let own_host = own_host.as_ref().map(uri_host_port).unwrap_or_default();
        let mut headers: Vec<ReplayHeader> = Vec::with_capacity(req.headers.len());
        for h in std::mem::take(&mut req.headers) {
            let mut fields = self.fields.iter();
            let f = fields.find(|f| f.name.eq_ignore_ascii_case(h.name.trim()));
            let Some((f, values)) =
                f.and_then(|f| Some((f, self.fill_field(f, h.value.trim(), false)?)))
            else {
                headers.push(h);
                continue;
            };
            let name = format!("header {}", f.name);
            // Its other lines are masked too: the client's come once.
            if done.contains(&name) && f.stored.iter().any(|s| s == h.value.trim()) {
                continue;
            }
            note(&mut done, name);
            if h.value.trim() == MASK_HOST && !self.goes_to(own_host) {
                headers.push(ReplayHeader {
                    name: h.name,
                    value: own_host.to_owned(),
                });
                continue;
            }
            headers.extend(values.into_iter().map(|value| ReplayHeader {
                name: h.name.clone(),
                value,
            }));
        }
        req.headers = headers;
        req.put_back = done;
        Ok(())
    }

    /// An error when `text`, a URL or a request line put back, still holds the placeholder of a
    /// value the client did not send.
    fn told_url(&self, text: &str) -> Result<(), String> {
        let token = &MASK_PATH[1..];
        let nobodys = self.client.meta.url.contains(token) && text.contains(token);
        if nobodys {
            Err(NO_URL_VALUE.to_owned())
        } else {
            Ok(())
        }
    }

    fn goes_to(&self, host: &str) -> bool {
        let url = self.client.meta.url.parse::<Uri>();
        url.is_ok_and(|u| uri_host_port(&u).eq_ignore_ascii_case(host))
    }

    /// `url` with the masked host and path put back, each on its own: the caller's path and query
    /// stay as written.
    fn put_back_url(&self, url: &str, done: &mut Vec<String>) -> Option<String> {
        let stored: Uri = self.url.parse().ok()?;
        let client: Uri = self.client.meta.url.parse().ok()?;
        let given: Uri = url.trim().parse().ok()?;
        let mut parts: Parts = given.clone().into_parts();
        let mut any = false;
        if stored.host() == Some(MASK_HOST) && given.host() == Some(MASK_HOST) {
            parts.scheme = client.scheme().cloned();
            parts.authority = client.authority().cloned();
            note(done, "url host".to_owned());
            any = true;
        }
        let path = |u: &Uri| {
            u.path_and_query()
                .map_or("/", PathAndQuery::as_str)
                .to_owned()
        };
        if let Some(pq) = self.put_back_path(&path(&stored), &path(&given), &path(&client)) {
            parts.path_and_query = pq.parse().ok();
            note(done, "url path".to_owned());
            any = true;
        }
        any.then(|| Uri::from_parts(parts).ok())
            .flatten()
            .map(|u| u.to_string())
    }

    /// The caller's path and query `given` without the placeholder of `stored`.
    fn put_back_path(&self, stored: &str, given: &str, client: &str) -> Option<String> {
        let token = &MASK_PATH[1..];
        if !stored.contains(token) || !given.contains(token) {
            return None;
        }
        if given == stored {
            return Some(client.to_owned());
        }
        if stored == MASK_PATH
            && let Some(rest) = given.strip_prefix(MASK_PATH)
        {
            let path = client.split('?').next().unwrap_or_default();
            return Some(format!("{path}{rest}"));
        }
        Some(given.replace(token, ""))
    }

    /// The method and the target of the request line of `raw`, put back.
    fn put_back_line(&self, raw: &mut Vec<u8>, done: &mut Vec<String>) {
        let end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
        let Ok(line) = std::str::from_utf8(&raw[..end]) else {
            return;
        };
        let mut words: Vec<String> = line.split(' ').map(str::to_owned).collect();
        if self.method == MASK && words[0] == MASK {
            words[0].clone_from(&self.client.meta.method);
            note(done, "method".to_owned());
        }
        if let Some(target) = words.get_mut(1) {
            let url = match target.strip_prefix('/') {
                Some(_) => format!("http://h{target}"),
                None => target.clone(),
            };
            if let Some(url) = self.put_back_url(&url, done) {
                *target = url.strip_prefix("http://h").unwrap_or(&url).to_owned();
            }
        }
        let new = words.join(" ");
        if new != line {
            raw.splice(..end, new.into_bytes());
        }
    }

    /// What to record of a request sent with [`MaskedRequest::fill`] and of its answer: hides
    /// what the rules wrote in them, and tells the change. `None` when none of it was sent.
    pub(crate) fn hide_sent(
        &self,
        req_head: &mut String,
        req_body: &mut Vec<u8>,
        resp_head: &mut String,
        resp_body: &mut Vec<u8>,
        (method, url): (&str, &str),
    ) -> Option<Changes> {
        let mut client = String::with_capacity(req_head.len());
        let mut shown = String::with_capacity(req_head.len());
        for (i, line) in req_head.lines().enumerate() {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            let mut fields = self.fields.iter().filter(|_| i > 0);
            let f = fields.find(|f| f.name.eq_ignore_ascii_case(name.trim()));
            let sent = f.and_then(|f| Some((f, f.ruled.as_ref()?)));
            let sent = sent.and_then(|(f, ruled)| {
                // Of an Intruder row it is hidden already.
                let hidden = value.contains(MASK).then(|| value.to_owned());
                Some((f, ruled.iter().find_map(|v| replaced(value, v)).or(hidden)?))
            });
            let Some((f, hidden)) = sent else {
                for out in [&mut client, &mut shown] {
                    out.push_str(line);
                    out.push('\n');
                }
                continue;
            };
            shown.push_str(&format!("{name}:{hidden}\n"));
            let own = f.client.first().map_or("", String::as_str);
            let own = hidden.replace(MASK, own);
            if !own.trim().is_empty() {
                client.push_str(&format!("{name}:{own}\n"));
            }
        }
        let mut body = None;
        let ruled = self.ruled_body.as_ref();
        if ruled.is_some_and(|b| b == req_body || req_body == MASK.as_bytes()) {
            *req_body = MASK.as_bytes().to_vec();
            body = Some(self.client_body.clone());
        }
        let sent_body = req_body.clone();
        self.secrets.hide_message(&mut shown, req_body);
        if body.is_none() && (*req_body != sent_body || holds(req_body, MASK)) {
            // A request smuggled in the body, with the client's own fields.
            let own = self.fill_lines(req_body, false, &mut Vec::new());
            body = (own != *req_body).then_some(own);
        }
        let mut lines = Vec::new();
        let echoed = hide_answer(&self.secrets, resp_head, resp_body, &mut lines);
        let wrote = shown != *req_head || body.is_some() || *req_body != sent_body;
        if !wrote && !echoed {
            return None;
        }
        let mut changes = Changes {
            masked: if echoed {
                Sides::RESP
            } else {
                Sides::default()
            },
            ..Changes::default()
        };
        if wrote {
            self.secrets.hide_text(&mut client);
            *req_head = shown;
            changes.masked = changes.masked.or(Sides::REQ);
            changes.lines.clone_from(&self.lines);
            changes.original_request = Some(OtherVersion {
                method: method.to_owned(),
                url: url.to_owned(),
                head: client,
                body,
                ..OtherVersion::default()
            });
        }
        changes.lines.append(&mut lines);
        Some(changes)
    }
}

fn note(done: &mut Vec<String>, what: String) {
    if !done.contains(&what) {
        done.push(what);
    }
}

/// The request head `head` with its `Content-Length: {was}` set to `is`.
fn with_length(head: &[u8], was: usize, is: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 4);
    for line in head.split_inclusive(|&c| c == b'\n') {
        let text = String::from_utf8_lossy(line);
        match text.split_once(':') {
            Some((n, v))
                if n.trim().eq_ignore_ascii_case("content-length")
                    && v.trim().parse() == Ok(was) =>
            {
                let end = &text[text.trim_end_matches(['\r', '\n']).len()..];
                out.extend_from_slice(format!("{n}: {is}{end}").as_bytes());
            }
            _ => out.extend_from_slice(line),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_value_is_hidden_where_it_stands_alone() {
        for (text, v, shown) in [
            (" took 2100 ms", "1", None),
            (" 1.5, a-1, 10:01", "1", None),
            (" 1", "1", Some(" <sensitive>")),
            (" on, 1; q=1", "1", Some(" on, <sensitive>; q=<sensitive>")),
            (" ab'\"probe", "ab", Some(" <sensitive>'\"probe")),
            (" xs3cr3tx", "s3cr3t", Some(" x<sensitive>x")),
        ] {
            assert_eq!(replaced(text, v).as_deref(), shown, "{text}");
        }
    }
}

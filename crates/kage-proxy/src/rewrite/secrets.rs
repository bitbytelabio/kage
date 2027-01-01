//! Values sensitive rules wrote, found again by value: in a field a hook copied one to, or in
//! what the server answers.
//!
//! A value is learned whole, and so are the parts of a structured one that are secrets themselves
//! ([`SecretParts`]). What bounds a false hit: nothing under [`MIN_HIDDEN`] bytes is looked for; a part
//! the message already held before the rule is not the rule's; a plain word or number is found
//! only where it stands alone, not inside another word. A value is found in any spelling
//! ([`escapes`]).

use std::borrow::Cow;
use std::fmt;
use std::io::Read;
use std::ops::Range;
use std::sync::{Arc, Mutex};

use http::Uri;
use http::uri::{Parts, PathAndQuery};
use kage_engine::uri_hostname;
use kage_rewrite::{
    ApplyResult, FIELD_RESPONSE, FIELD_TARGET, Request, Response, TraceLine, header_values,
};
use kage_view::spans::{self, Span};
use memchr::memmem;

use crate::rewrite::escapes::{self, WIDEST};
use crate::rewrite::mask::{MASK, MASK_PATH};
use crate::rewrite::parts::{SecretParts, credential_name};
use crate::store::RequestView;
use crate::store::agent::coded_reader;

/// Shortest value looked for in a message (shorter ones would hide unrelated text).
pub(crate) const MIN_HIDDEN: usize = 6;
/// Parts learned of one message at most.
const MAX_PARTS: usize = 64;
/// A run of letters this long is no word.
const LONGEST_WORD: usize = 24;
/// Most bytes kept of a decoded body a value was hidden in.
const MAX_PLAIN: usize = 64 << 20;
/// Most bytes of a decoded body searched for a value.
const MAX_SEARCHED: u64 = 1 << 30;

/// What a value in a URL or a form is percent-encoded of.
const QUERY_VALUE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Clone, PartialEq, Eq)]
struct Value {
    bytes: Vec<u8>,
    /// Only where no letter or digit touches it.
    alone: bool,
}

/// The values sensitive rules wrote, longest first.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secrets(Arc<Vec<Value>>);

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secrets({})", self.0.len())
    }
}

/// Where the proxy leaves what it learned for whoever sent the request.
pub(crate) type SharedSecrets = Arc<Mutex<Secrets>>;

/// The bytes of a message before the rules wrote to it.
#[derive(Default)]
pub(crate) struct Before<'a>(Vec<Cow<'a, [u8]>>);

impl<'a> Before<'a> {
    pub(crate) fn request(r: &'a Request) -> Self {
        let mut parts: Vec<Cow<'a, [u8]>> = vec![
            r.url.to_string().into_bytes().into(),
            r.body.as_slice().into(),
        ];
        parts.extend(r.header.values().flatten().map(|v| v.as_slice().into()));
        Self(parts)
    }

    pub(crate) fn response(r: &'a Response) -> Self {
        let mut parts: Vec<Cow<'a, [u8]>> = vec![r.body.as_slice().into()];
        parts.extend(r.header.values().flatten().map(|v| v.as_slice().into()));
        Self(parts)
    }

    pub(crate) fn bytes(b: &'a [u8]) -> Self {
        Self(vec![b.into()])
    }

    fn held(&self, v: &str) -> bool {
        let quoted = percent(v.as_bytes());
        self.0.iter().any(|b| {
            memmem::find(b, v.as_bytes()).is_some() || memmem::find(b, quoted.as_bytes()).is_some()
        })
    }
}

fn percent(v: &[u8]) -> String {
    percent_encoding::percent_encode(v, QUERY_VALUE).to_string()
}

/// Whether `v` is nothing but words or a number.
fn common(v: &str) -> bool {
    let word = |b: u8| b.is_ascii_alphabetic() || b"_-./, ".contains(&b);
    v.bytes().all(|b| b.is_ascii_digit()) || (v.len() < LONGEST_WORD && v.bytes().all(word))
}

/// What [`Secrets::hide_message`] did.
#[derive(Clone, Copy, Default)]
pub(crate) struct Hid {
    pub any: bool,
    /// The end of the decoded body is not kept.
    pub cut: bool,
}

/// Why the end of a body is missing.
pub(crate) const CUT: &str = "a sensitive value was hidden in the decoded body; what follows the kept part was too large or did not decode, and is not stored";

impl Secrets {
    /// Adds what the sensitive rules among those that made `r` of a message that was `before`
    /// wrote.
    pub(crate) fn learn(&mut self, r: &ApplyResult, request: bool, before: &Before<'_>) {
        if r.tainted.is_none() && r.secrets.is_empty() {
            return;
        }
        let mut new: Vec<Value> = Vec::new();
        let mut parts = SecretParts::default();
        for v in &r.secrets {
            add(&mut new, v.as_bytes());
        }
        let (header, body) = if request {
            (&r.request.header, &r.request.body)
        } else {
            (&r.response.header, &r.response.body)
        };
        for f in r.tainted.iter().flatten() {
            if let Some(name) = f.strip_prefix("header:") {
                for v in header_values(header, name) {
                    add(&mut new, v);
                    parts.header(name, v);
                }
                continue;
            }
            match f.as_str() {
                "body" => {
                    add(&mut new, body);
                    parts.body(body);
                }
                "url" => {
                    let pq = kage_rewrite::request_uri(&r.request.url);
                    add(&mut new, pq.as_bytes());
                    parts.path_query(pq);
                }
                FIELD_TARGET => add(&mut new, uri_hostname(&r.request.url).as_bytes()),
                FIELD_RESPONSE => {
                    let Some(answer) = &r.respond else { continue };
                    add(&mut new, &answer.body);
                    parts.body(&answer.body);
                    for (name, values) in &answer.header {
                        for v in values {
                            parts.header(name, v);
                            if credential_name(name) {
                                add(&mut new, v);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        self.extend(new, parts, before);
    }

    /// Adds what sensitive rules made of the WebSocket message `before`; `configured` are the
    /// values they are configured with.
    pub(crate) fn learn_message(&mut self, made: &[u8], before: &[u8], configured: &[String]) {
        let mut new = Vec::new();
        let mut parts = SecretParts::default();
        for v in configured {
            add(&mut new, v.as_bytes());
        }
        add(&mut new, made);
        parts.body(made);
        parts.command(&String::from_utf8_lossy(made));
        self.extend(new, parts, &Before::bytes(before));
    }

    fn extend(&mut self, mut new: Vec<Value>, parts: SecretParts, before: &Before<'_>) {
        let parts = parts.into_secrets().into_iter();
        let own = parts.filter(|v| v.len() >= MIN_HIDDEN && !before.held(v));
        for v in own.take(MAX_PARTS) {
            add(&mut new, v.as_bytes());
        }
        self.add_all(new);
    }

    fn add_all(&mut self, mut new: Vec<Value>) {
        if new.is_empty() {
            return;
        }
        new.extend(self.0.iter().cloned());
        new.sort_by(|a, b| (b.bytes.len(), &b.bytes).cmp(&(a.bytes.len(), &a.bytes)));
        new.dedup();
        self.0 = Arc::new(new);
    }

    /// These and `others`.
    #[must_use]
    pub(crate) fn and(mut self, others: &Self) -> Self {
        if self.is_empty() {
            return others.clone();
        }
        self.add_all(others.0.to_vec());
        self
    }

    /// `text` without them, to be shown.
    pub fn shown(&self, mut text: String) -> String {
        self.hide_text(&mut text);
        text
    }

    /// `url` without them in its path and query, to be shown.
    pub fn shown_url(&self, url: &str) -> String {
        let hidden = url.parse().ok().and_then(|u| self.hide_url(&u));
        hidden.map_or_else(|| url.to_owned(), |u| u.to_string())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Where values stand in `b`, in any spelling, in order and apart; `last` is the byte before
    /// `b`.
    fn found(&self, b: &[u8], last: Option<u8>) -> Vec<Span<()>> {
        if self.is_empty() {
            return Vec::new();
        }
        let found = escapes::search(b, |text| {
            let alone = |r: Range<usize>| {
                let left = r
                    .start
                    .checked_sub(1)
                    .map_or(last, |i| text.get(i).copied());
                let near = [left, text.get(r.end).copied()];
                !near.iter().flatten().any(u8::is_ascii_alphanumeric)
            };
            let mut found = Vec::new();
            for v in self.0.iter() {
                found.extend(spans::find(text, &v.bytes, memmem::find, |r| {
                    !v.alone || alone(r)
                }));
            }
            found
        });
        let hits = found.into_iter().map(|r| Span {
            start: r.start,
            end: r.end,
            tag: (),
        });
        spans::join(hits.collect())
    }

    /// `b` with [`MASK`] for every value in it; `None` when it has none.
    pub(crate) fn hide(&self, b: &[u8]) -> Option<Vec<u8>> {
        let found = self.found(b, None);
        if found.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(b.len());
        let mut at = 0;
        for r in found {
            out.extend_from_slice(&b[at..r.start]);
            out.extend_from_slice(MASK.as_bytes());
            at = r.end;
        }
        out.extend_from_slice(&b[at..]);
        Some(out)
    }

    /// [`Secrets::hide`] in place: whether there was one.
    pub(crate) fn hide_in(&self, b: &mut Vec<u8>) -> bool {
        let hidden = self.hide(b);
        let any = hidden.is_some();
        if let Some(h) = hidden {
            *b = h;
        }
        any
    }

    pub(crate) fn hide_text(&self, s: &mut String) -> bool {
        let hidden = self.hide(s.as_bytes());
        let any = hidden.is_some();
        if let Some(h) = hidden {
            *s = String::from_utf8_lossy(&h).into_owned();
        }
        any
    }

    /// Hides the values in a stored head and body. A body found to hold one only once its
    /// `Content-Encoding` is undone is kept decoded; one that holds none stays as it came.
    pub(crate) fn hide_message(&self, head: &mut String, body: &mut Vec<u8>) -> Hid {
        if self.is_empty() {
            return Hid::default();
        }
        let in_head = self.hide_text(head);
        let (reader, coded) = coded_reader(head, Box::new(body.as_slice()));
        if coded && !body.is_empty() {
            let mut plain = Vec::new();
            let hid = self.hide_coded(reader, MAX_PLAIN as u64, |b| {
                plain.extend_from_slice(b);
                true
            });
            if hid.any {
                *body = plain;
                *head = without_field(head, "Content-Encoding");
                return hid;
            }
            return Hid {
                any: in_head,
                cut: false,
            };
        }
        drop(reader);
        Hid {
            any: self.hide_in(body) || in_head,
            cut: false,
        }
    }

    /// Reads all of a decoded body and gives `keep` its first `most` bytes without the values,
    /// until `keep` refuses. What it kept is worth something only when a value was found.
    pub(crate) fn hide_coded(
        &self,
        mut r: impl Read,
        most: u64,
        mut keep: impl FnMut(&[u8]) -> bool,
    ) -> Hid {
        let mut hider = Hider::new(self.clone());
        let mut buf = vec![0; 64 << 10];
        let mut out = Vec::new();
        let (mut read, mut cut) = (0u64, false);
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => {
                    hider.end(&mut out);
                    if !cut {
                        cut = !keep(&out);
                    }
                    break;
                }
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    hider.end(&mut out);
                    let _ = keep(&out);
                    cut = true;
                    break;
                }
            };
            read += n as u64;
            hider.push(&buf[..n], &mut out);
            if !cut {
                cut = !keep(&out) || read >= most;
            }
            out.clear();
            if cut && hider.hid {
                break;
            }
            if read >= MAX_SEARCHED {
                // Nobody can say it holds none.
                hider.hid = true;
                break;
            }
        }
        Hid {
            any: hider.hid,
            cut,
        }
    }

    pub(crate) fn hide_request(&self, v: &mut RequestView) -> Hid {
        let mut hid = self.hide_message(&mut v.head, &mut v.body);
        if let Some(url) = &v.url
            && let Some(hidden) = self.hide_url(url)
        {
            if let Some(pq) = hidden.path_and_query() {
                let (line, fields) = v.head.split_once('\n').unwrap_or((&v.head, ""));
                let proto = line.rsplit(' ').next().unwrap_or_default();
                v.head = format!("{} {pq} {proto}\n{fields}", v.method);
            }
            v.url = Some(hidden);
            hid.any = true;
        }
        hid
    }

    /// `url` without the values in its path and query; `None` when it has none.
    pub(crate) fn hide_url(&self, url: &Uri) -> Option<Uri> {
        let hidden = self.hide(url.path_and_query()?.as_str().as_bytes())?;
        let hidden = String::from_utf8_lossy(&hidden).replace(MASK, &MASK_PATH[1..]);
        let mut parts: Parts = url.clone().into_parts();
        let pq = hidden.parse::<PathAndQuery>();
        parts.path_and_query = Some(pq.unwrap_or_else(|_| PathAndQuery::from_static(MASK_PATH)));
        Uri::from_parts(parts).ok()
    }

    /// Hides the values a hook's line of the trace shows.
    pub(crate) fn hide_lines(&self, lines: &mut [TraceLine]) {
        for l in lines {
            if self.hide_in(&mut l.after) {
                // A plain hash would let a guess be checked.
                l.after_hash.clear();
            }
        }
    }
}

fn add(to: &mut Vec<Value>, v: &[u8]) {
    let v = v.trim_ascii();
    if v.len() < MIN_HIDDEN {
        return;
    }
    let alone = v.iter().all(u8::is_ascii_digit) || std::str::from_utf8(v).is_ok_and(common);
    for bytes in escapes::readings(v) {
        if bytes.len() < MIN_HIDDEN {
            break;
        }
        // As a form writes it.
        if bytes.contains(&b' ') {
            let plus = bytes.iter().map(|&b| if b == b' ' { b'+' } else { b });
            to.push(Value {
                bytes: plus.collect(),
                alone,
            });
        }
        to.push(Value { bytes, alone });
    }
}

/// Hides values in a body that comes in pieces.
pub(crate) struct Hider {
    secrets: Secrets,
    /// The end of what came, which may be the start of a value.
    held: Vec<u8>,
    /// Bytes at the start of `held` that the last mask given out stands for.
    masked: usize,
    /// The byte before `held`.
    last: Option<u8>,
    pub hid: bool,
}

/// Most bytes held back for the escapes of a value.
const MAX_ESCAPED: usize = 1 << 20;
/// Bytes gathered before they are searched.
const HIDER_BATCH: usize = 64 << 10;

impl Hider {
    pub(crate) fn new(secrets: Secrets) -> Self {
        Self {
            secrets,
            held: Vec::new(),
            masked: 0,
            last: None,
            hid: false,
        }
    }

    /// Takes `b` and adds to `out` what is safe by now.
    pub(crate) fn push(&mut self, b: &[u8], out: &mut Vec<u8>) {
        self.held.extend_from_slice(b);
        // The longest value with every byte escaped (of a very long one, not every byte), and the
        // byte behind it, which tells whether it stands alone.
        let longest = self.secrets.0.first().map_or(0, |v| v.bytes.len());
        let keep = (longest * WIDEST).min(longest.max(MAX_ESCAPED)) + WIDEST;
        if self.held.len() >= keep + HIDER_BATCH.max(keep) {
            self.release(keep, out);
        }
    }

    pub(crate) fn end(&mut self, out: &mut Vec<u8>) {
        self.release(0, out);
    }

    fn release(&mut self, keep: usize, out: &mut Vec<u8>) {
        let mut cut = self.held.len().saturating_sub(keep);
        if keep > 0 {
            cut = escapes::between(&self.held, cut);
        }
        let mut at = self.masked;
        for s in self.secrets.found(&self.held, self.last) {
            if s.start >= cut {
                break;
            }
            if s.start >= at {
                out.extend_from_slice(&self.held[at..s.start]);
                out.extend_from_slice(MASK.as_bytes());
                self.hid = true;
            }
            at = at.max(s.end);
        }
        if at < cut {
            out.extend_from_slice(&self.held[at..cut]);
            at = cut;
        }
        // What is masked beyond `cut` stays: a value that is not all here yet may overlap it.
        self.masked = at - cut;
        if let Some(i) = cut.checked_sub(1) {
            self.last = self.held.get(i).copied();
        }
        self.held.drain(..cut);
    }
}

pub(crate) fn without_field(head: &str, name: &str) -> String {
    let mut out = String::with_capacity(head.len());
    for (i, l) in head.lines().enumerate() {
        let field = l.split(':').next().unwrap_or_default().trim();
        if i == 0 || !field.eq_ignore_ascii_case(name) {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn learned(name: &str, value: &str, before: &str) -> Secrets {
        let field = if name == "body" {
            name.to_owned()
        } else {
            format!("header:{name}")
        };
        let mut r = ApplyResult {
            tainted: Some(BTreeSet::from([field])),
            ..ApplyResult::default()
        };
        if name == "body" {
            r.request.body = value.as_bytes().to_vec();
        } else {
            r.request
                .header
                .insert(name.to_owned(), vec![value.as_bytes().to_vec()]);
        }
        let mut s = Secrets::default();
        s.learn(&r, true, &Before::bytes(before.as_bytes()));
        s
    }

    fn hidden(s: &Secrets, text: &str) -> String {
        let h = s.hide(text.as_bytes());
        h.map_or_else(|| text.to_owned(), |h| String::from_utf8(h).unwrap())
    }

    #[test]
    fn a_value_is_hidden_in_every_spelling() {
        let s = learned("X-Key", "Zm9v+YmFy/cXV4!Cg==", "");
        for text in [
            r#"{"k":"Zm9v\u002BYmFy/cXV4!Cg=="}"#,
            r#"{"k":"Zm9v+YmFy\/cXV4!Cg\u003d\u003d"}"#,
            "<b>Zm9v&#43;YmFy/cXV4!Cg==</b>",
            "<b>Zm9v&plus;YmFy&#x2F;cXV4&#x21;Cg&equals;=</b>",
            "?k=Zm9v%2BYmFy/cXV4!Cg%3D%3D&x",
            "?k=Zm9v%2BYmFy%2fcXV4!Cg%3D%3d&x",
            "?k=Zm9v%252BYmFy%252FcXV4%2521Cg%253D%253D&x",
            r#"{"k":"{\"k\":\"Zm9v+YmFy\\\/cXV4!Cg\\u003d=\"}"}"#,
            r"k='Zm9v\x2bYmFy/cXV4!Cg=='",
        ] {
            let shown = hidden(&s, text);
            assert!(
                shown.contains(MASK) && !shown.contains("Zm9v"),
                "{text}: {shown}"
            );
            assert_eq!(shown.chars().last(), text.chars().last());
            // And however the answer comes.
            for size in [1, 5] {
                let mut h = Hider::new(s.clone());
                let mut out = Vec::new();
                for c in text.as_bytes().chunks(size) {
                    h.push(c, &mut out);
                    h.release(200, &mut out);
                }
                h.end(&mut out);
                assert_eq!(String::from_utf8(out).unwrap(), shown);
            }
        }
        // One that holds an escape itself, and one with a space and a letter outside ASCII.
        let s = learned("X-Key", "k%2Fey-value1", "");
        for text in ["k%2Fey-value1", "k%252Fey-value1", "k%252fey%2dvalue1"] {
            assert_eq!(hidden(&s, text), MASK, "{text}");
        }
        let s = learned("X-Key", "clé secrète 1", "");
        for text in [
            "clé secrète 1",
            r"cl\u00e9 secr\u00E8te 1",
            "cl%C3%A9+secr%c3%a8te+1",
        ] {
            assert_eq!(hidden(&s, text), MASK, "{text}");
        }
    }

    /// What a test proves with stays, whatever else the sensitive message carried.
    #[test]
    fn only_the_secrets_among_the_parts_are_hidden() {
        let proof = [
            ("id", "ord-1002"),
            ("email", "bob@app.test"),
            ("date", "2026-12-22"),
            ("at", "2026-12-22T10:00:00.000Z"),
            ("amount", "100.00"),
            ("version", "v1.2.3"),
            ("build", "1.10.3-rc"),
            ("shipping", "standard"),
            ("keyword", "laptop"),
            ("zipcode", "700000"),
            ("author", "nguyen"),
            ("uuid", "3f2b8c1e-9d4a-4c55-8a77-0b1c2d3e4f50"),
            ("object", "64b7f0c2a1e4d9f3b2c1a0de"),
            ("payment", "pi_3MtwBwLkdIwHu7ix28a3tqPa"),
            ("file", "Invoice-2026-12-22-ACME-Corp-Final.pdf"),
            ("grant_type", "client_credentials"),
            ("token_type", "Bearer"),
            ("callback", "https://app.test/cb"),
        ];
        let secret = [
            ("token", "tok-998877"),
            ("apiKey", "k-12345"),
            ("otp", "123456"),
            ("password", "correct horse"),
            ("blob", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-abc"),
        ];
        let all: serde_json::Map<String, serde_json::Value> = proof
            .iter()
            .chain(&secret)
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect();
        let json = serde_json::Value::Object(all).to_string();
        let form: Vec<String> = proof
            .iter()
            .chain(&secret)
            .map(|(k, v)| format!("{k}={}", percent(v.as_bytes())))
            .collect();
        let xml: String = proof
            .iter()
            .chain(&secret)
            .map(|(k, v)| format!("<{k}>{v}</{k}>"))
            .collect();
        let field = |(k, v): &(&str, &str)| {
            format!("--b1\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
        };
        let multipart: String = proof.iter().chain(&secret).map(field).collect();
        let inner = serde_json::json!({ "message": json, "n": 1 }).to_string();
        for (name, value) in [
            ("body", json.clone()),
            ("body", form.join("&")),
            ("body", format!("<r>{xml}</r>")),
            ("body", format!("{multipart}--b1--\r\n")),
            ("body", inner),
            ("Cookie", form.join("; ").replace("%20", " ")),
            ("X-Auth", form.join("&")),
        ] {
            let s = learned(name, &value, "");
            for (k, v) in proof {
                let text = format!("{{\"x\": \"{v}\"}}");
                assert_eq!(hidden(&s, &text), text, "{name} {k}: {value}");
            }
            for (k, v) in secret {
                // A cookie's value is as it is written.
                let v = if name.len() == 6 {
                    percent(v.as_bytes()).replace("%20", " ")
                } else {
                    v.to_owned()
                };
                assert_eq!(
                    hidden(&s, &format!("a {v}.")),
                    "a <sensitive>.",
                    "{name} {k}: {value}"
                );
            }
        }
    }

    #[test]
    fn the_credential_within_a_header_or_a_path_is_hidden() {
        for (name, value, inner) in [
            ("Authorization", "Bearer tok-998877", "tok-998877"),
            ("Authorization", "Token token=T0k3n-abcdef", "T0k3n-abcdef"),
            ("Authorization", "Basic Ym9iOmh1bnRlcjI=", "hunter2"),
            (
                "Authorization",
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=5d672d79c1",
                "5d672d79c1",
            ),
            (
                "Authorization",
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260101/us-east-1/s3/aws4_request, Signature=5d672d79c1",
                "AKIDEXAMPLE",
            ),
            ("X-Auth", "user=u1&key=K3y-abcdef", "K3y-abcdef"),
        ] {
            let s = learned(name, value, "");
            assert_eq!(
                hidden(&s, &format!("<{inner}>")),
                "<<sensitive>>",
                "{value}"
            );
        }
        let s = learned("X-Note", "about ord-1002", "");
        assert_eq!(hidden(&s, "ord-1002"), "ord-1002");

        let url = |path: &str| {
            let mut r = ApplyResult {
                tainted: Some(BTreeSet::from(["url".to_owned()])),
                ..ApplyResult::default()
            };
            r.request.url = format!("http://h{path}").parse().unwrap();
            let mut s = Secrets::default();
            s.learn(&r, true, &Before::bytes(b"/hook/x/run"));
            s
        };
        assert_eq!(hidden(&url("/hook/P4th-abcdef/run"), "P4th-abcdef"), MASK);
        assert_eq!(hidden(&url("/hook/p4th-abcdef/run"), "p4th-abcdef"), MASK);
        let s =
            url("/api/v2/orders/ord-1002/items/3f2b8c1e-9d4a-4c55-8a77-0b1c2d3e4f50?id=ord-1003");
        for v in [
            "ord-1002",
            "ord-1003",
            "3f2b8c1e-9d4a-4c55-8a77-0b1c2d3e4f50",
            "orders",
        ] {
            assert_eq!(hidden(&s, v), v);
        }
    }

    #[test]
    fn what_a_rule_sets_whole_and_what_was_there() {
        let mut r = ApplyResult {
            secrets: vec!["ord-1002".to_owned()],
            ..ApplyResult::default()
        };
        r.tainted = Some(BTreeSet::from(["header:X-Id".to_owned()]));
        r.request
            .header
            .insert("X-Id".to_owned(), vec![b"ord-1002".to_vec()]);
        let mut s = Secrets::default();
        s.learn(&r, true, &Before::bytes(b"ord-1002"));
        assert_eq!(hidden(&s, "ord-1002"), MASK);
        // The client's own.
        let s = learned("body", "token=App-1234&secret=password", "app=App-1234");
        assert_eq!(hidden(&s, "App-1234 passwords"), "App-1234 passwords");
        assert_eq!(hidden(&s, "a password."), "a <sensitive>.");
    }

    #[test]
    fn a_value_split_over_pieces_is_hidden() {
        let s = learned("X-Key", "s3cr3t-value", "");
        let text = "ab s3cr3t-value cd ".repeat(9_000);
        for size in [1, 7, 70_000] {
            let mut h = Hider::new(s.clone());
            let mut out = Vec::new();
            for c in text.as_bytes().chunks(size) {
                h.push(c, &mut out);
            }
            h.end(&mut out);
            assert!(h.hid && out == "ab <sensitive> cd ".repeat(9_000).as_bytes());
        }
    }

    /// [`Secrets`] of just `values`, and where none of them stands in `text`, looked up at every
    /// place.
    fn plain(values: &[String], text: &str) -> (Secrets, String) {
        let mut s = Secrets::default();
        s.add_all(
            values
                .iter()
                .map(|v| Value {
                    bytes: v.clone().into_bytes(),
                    alone: false,
                })
                .collect(),
        );
        let mut shown: Vec<Option<char>> = text.chars().map(Some).collect();
        for v in values {
            for at in 0..text.len() {
                if text[at..].starts_with(v.as_str()) {
                    shown[at..at + v.len()].fill(None);
                }
            }
        }
        (s, shown.into_iter().flatten().collect())
    }

    /// Nothing of a value that lies inside a match is shown, whatever the values are, and however
    /// the text comes.
    #[test]
    fn only_what_lies_inside_no_value_is_shown() {
        let (s, _) = plain(&["1a1a1a".to_owned()], "");
        assert_eq!(hidden(&s, "x1a1a1a1ay"), format!("x{MASK}y"));

        let mut seed = 3_u64;
        let mut next = |below: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(seed >> 33).unwrap() % below
        };
        for _ in 0..300 {
            // Few letters, so that values overlap each other and themselves.
            let mut word =
                |len: usize| -> String { (0..len).map(|_| ["1", "a", "1a1a1"][next(3)]).collect() };
            let text = word(200);
            let values = [word(4), word(6), word(8)];
            let (s, shown) = plain(&values, &text);
            let whole = hidden(&s, &text);
            assert_eq!(whole.replace(MASK, ""), shown, "{text} {values:?}");
            // The least that is held back for values this long.
            let keep = WIDEST + values.iter().map(String::len).max().unwrap();
            for size in [1, 7, 90] {
                let mut h = Hider::new(s.clone());
                let mut out = Vec::new();
                for c in text.as_bytes().chunks(size) {
                    h.push(c, &mut out);
                    h.release(keep, &mut out);
                }
                h.end(&mut out);
                assert_eq!(String::from_utf8(out).unwrap(), whole, "{text} {values:?}");
            }
        }
    }

    #[test]
    fn a_body_over_the_limit_is_cut_only_when_it_holds_a_value() {
        let s = learned("X-Key", "s3cr3t-value", "");
        let read = |end: &str| {
            let body = format!("{}{end}", "x".repeat(300_000));
            let mut kept = Vec::new();
            let hid = s.hide_coded(body.as_bytes(), 100_000, |b| {
                kept.extend_from_slice(b);
                true
            });
            (hid.any, hid.cut, kept.len() < body.len())
        };
        assert_eq!(read("s3cr3t-value"), (true, true, true));
        assert!(!read("").0, "stored as it came");
    }
}

//! kage's Rhai types: namespaces (`history`, `http`, …), `Exchange`, `Message`, `Request`
//! and the masked `Secret`.

use std::sync::Arc;

use rhai::{Array, Dynamic, Engine, EvalAltResult, INT, ImmutableString, Map as RMap, Position};
use serde_json::{Map, Value, json};

use super::convert::{Mode, from_json, from_json_plain, is_secret_envelope, to_json};
use crate::registry::CallError;

/// Calls a registry function by dotted name with an argument object.
pub(crate) type Caller = Arc<dyn Fn(&str, Value) -> Result<Value, CallError> + Send + Sync>;

pub(crate) type RResult<T> = Result<T, Box<EvalAltResult>>;

/// A function error as a Rhai runtime error carrying `#{code, message, hint, exit}`.
pub(crate) fn rhai_err(e: CallError) -> Box<EvalAltResult> {
    let mut m = RMap::new();
    m.insert("code".into(), e.code.into());
    m.insert("message".into(), e.message.into());
    m.insert("hint".into(), e.hint.into());
    m.insert("exit".into(), INT::from(e.exit).into());
    Box::new(EvalAltResult::ErrorRuntime(
        Dynamic::from_map(m),
        Position::NONE,
    ))
}

fn usage(msg: impl Into<String>) -> Box<EvalAltResult> {
    rhai_err(CallError::usage(msg))
}

/// A global namespace object (`history`, `http`, `scope`, …); methods dispatch to
/// `<namespace>.<method>` in the registry.
#[derive(Debug, Clone)]
pub struct Namespace(pub ImmutableString);

/// A recorded exchange (metadata; bodies load on demand).
#[derive(Debug, Clone)]
pub struct Exchange(pub Map<String, Value>);

/// One side of an exchange.
#[derive(Debug, Clone)]
pub struct Message(pub Map<String, Value>);

/// An editable request (`ex.to_req()`), sent with `http.send`.
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// `body` is the base64 of a body that is not UTF-8 text (sent decoded).
    pub body_base64: bool,
    /// The exchange it derives from.
    pub parent: String,
    /// Derived from a recorded exchange: vault placeholders in its fields stay unexpanded.
    pub recorded: bool,
    /// `(plaintext, mask)` of every [`Secret`] put into the request: sent in plaintext, read
    /// back masked.
    pub secrets: Vec<(String, String)>,
    /// With `recorded`: the placeholders the script's own edits wrote (filled in at send; any
    /// other placeholder in the request was written by the target and stays as is).
    pub placeholders: Vec<String>,
    /// With `recorded`: the placeholders the target wrote. An edit carrying one along (a
    /// header read, appended to and set again) never makes it the script's own.
    pub foreign: Vec<String>,
    /// Whether any [`Secret`] (even an empty one) was put into the request.
    pub has_secret: bool,
    /// The URL / body / headers / method / parent were re-encoded or built from a
    /// compound/opaque secret value: a secret inside them may now be in a form masking cannot
    /// match (or empty), so they read back opaque.
    pub opaque_method: bool,
    pub opaque_url: bool,
    pub opaque_body: bool,
    pub opaque_headers: bool,
    pub opaque_header_keys: bool,
    pub opaque_parent: bool,
}

/// A `{{kind}}` / `{{kind:arg}}` placeholder (as kage-vault's template reads them).
static PLACEHOLDER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\{\{([a-z]+)(?::([^{}\s]*))?\}\}").expect("valid literal regex")
});

/// A vault value: shown masked, sent in plaintext when passed to a function.
#[derive(Clone)]
pub struct Secret {
    pub masked: String,
    pub value: String,
    /// Vault reference (`acct:alice.password`, `secret:<label>`); empty for derived values.
    pub reference: String,
    /// Optional secret kind (for disambiguating duplicate-label `secret:` lookups on `reveal()`).
    pub kind: String,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.masked)
    }
}

impl Secret {
    pub(crate) fn from_json(m: &Map<String, Value>) -> Self {
        let s = |k: &str| {
            m.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            masked: s("masked"),
            value: s("value"),
            reference: s("ref"),
            kind: s("kind"),
        }
    }
}

fn s_of(m: &Map<String, Value>, keys: &[&str]) -> String {
    for k in keys {
        match m.get(*k) {
            Some(Value::String(s)) => return s.clone(),
            Some(Value::Number(n)) => return n.to_string(),
            _ => {}
        }
    }
    String::new()
}

fn i_of(m: &Map<String, Value>, keys: &[&str]) -> INT {
    for k in keys {
        if let Some(v) = m.get(*k) {
            if let Some(i) = v.as_i64() {
                return i;
            }
            if let Some(i) = v.as_str().and_then(|s| s.parse().ok()) {
                return i;
            }
        }
    }
    0
}

impl Exchange {
    pub(crate) fn id(&self) -> String {
        s_of(&self.0, &["id"])
    }
}

impl Request {
    /// Whether this request carries any secret (even an empty one) or any opaque field.
    pub(crate) fn is_tainted(&self) -> bool {
        self.has_secret
            || !self.secrets.is_empty()
            || self.opaque_method
            || self.opaque_url
            || self.opaque_body
            || self.opaque_headers
            || self.opaque_header_keys
            || self.opaque_parent
    }

    pub(crate) fn from_json(m: &Map<String, Value>) -> Self {
        // A field the daemon hands over as a Secret (it holds a vault value): sent as
        // recorded, read back masked.
        let mut held: Vec<(String, String)> = Vec::new();
        let mut has_secret = false;
        let mut text = |v: Option<&Value>| -> String {
            match v {
                Some(Value::Object(o)) if is_secret_envelope(o) => {
                    has_secret = true;
                    let s = o.get("$secret").and_then(Value::as_object);
                    let get = |k: &str| {
                        s.and_then(|s| s.get(k))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned()
                    };
                    let (value, masked) = (get("value"), get("masked"));
                    if !value.is_empty() {
                        held.push((value.clone(), masked));
                    }
                    value
                }
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            }
        };
        let headers = match m.get("headers") {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|h| match h {
                    Value::Array(kv) if kv.len() == 2 => Some((text(kv.first()), text(kv.get(1)))),
                    Value::Object(o) => Some((text(o.get("name")), text(o.get("value")))),
                    _ => None,
                })
                .collect(),
            Some(Value::Object(o)) => o.iter().map(|(k, v)| (k.clone(), text(Some(v)))).collect(),
            _ => Vec::new(),
        };
        let method = text(m.get("method")).to_uppercase();
        let url = text(m.get("url"));
        let body = text(m.get("body"));
        let parent = text(m.get("parent").or_else(|| m.get("parent_id")));
        let mut r = Self {
            method,
            url,
            headers,
            body,
            body_base64: m
                .get("body_base64")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            parent,
            recorded: m.get("recorded").and_then(Value::as_bool).unwrap_or(false),
            secrets: Vec::new(),
            placeholders: m
                .get("placeholders")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            foreign: Vec::new(),
            has_secret,
            opaque_method: false,
            opaque_url: false,
            opaque_body: false,
            opaque_headers: false,
            opaque_header_keys: false,
            opaque_parent: false,
        };
        if r.recorded {
            let fields = std::iter::once(r.url.as_str())
                .chain(r.headers.iter().flat_map(|(k, v)| [k.as_str(), v.as_str()]))
                .chain(std::iter::once(r.body.as_str()));
            let mut foreign: Vec<String> = Vec::new();
            for f in fields {
                for p in PLACEHOLDER.find_iter(f) {
                    let p = p.as_str();
                    if !r.placeholders.iter().any(|o| o == p) && !foreign.iter().any(|o| o == p) {
                        foreign.push(p.to_owned());
                    }
                }
            }
            r.foreign = foreign;
        }
        if !held.is_empty() {
            held.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
            r.secrets = held;
        }
        r
    }

    /// Notes the placeholders of a value the script wrote into a recorded request. Vault
    /// placeholders are never adopted: a script cannot tell one it wrote from one it copied out
    /// of a response; vault values go in as `Secret`s instead.
    fn own(&mut self, text: &str) {
        if !self.recorded {
            return;
        }
        for m in PLACEHOLDER.captures_iter(text) {
            if matches!(m.get(1).map(|k| k.as_str()), Some("acct" | "secret")) {
                continue;
            }
            let p = m.get(0).map_or("", |p| p.as_str());
            if !self.placeholders.iter().any(|o| o == p) && !self.foreign.iter().any(|o| o == p) {
                self.placeholders.push(p.to_owned());
            }
        }
    }

    /// The first placeholder of a recorded request that the script did not write.
    fn foreign_placeholder(&self, text: &str) -> Option<String> {
        if !self.recorded {
            return None;
        }
        PLACEHOLDER
            .find_iter(text)
            .find(|m| !self.placeholders.iter().any(|p| p == m.as_str()))
            .map(|m| m.as_str().to_owned())
    }

    /// `t` with the plaintext of every secret put into the request masked.
    pub(crate) fn masked(&self, t: &str) -> String {
        let masks = self
            .secrets
            .iter()
            .map(|(plain, mask)| (plain, mask.as_str()));
        kage_view::spans::replace(t, masks, memchr::memmem::find).unwrap_or_else(|| t.to_owned())
    }

    /// Remembers the secrets inside `v` (longest first, so a secret containing another
    /// masks whole), each also as the setters write it: form/query-encoded and JSON-escaped.
    fn taint(&mut self, v: &Dynamic) {
        self.has_secret |= holds_secret(v);
        let mut found = Vec::new();
        collect_secrets(v, &mut found);
        for (plain, mask) in found {
            // The method is stored uppercased.
            let upper = plain.to_uppercase();
            if upper != plain {
                self.secrets.push((upper, mask.clone()));
            }
            self.secrets.extend(secret_forms(&plain, &mask));
        }
        // Longest first; equal texts side by side for `dedup_by`.
        self.secrets
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        self.secrets.dedup_by(|a, b| a.0 == b.0);
    }

    /// The request as a script sees it (secrets masked, re-encoded fields opaque).
    pub(crate) fn to_json_masked(&self) -> Value {
        let mut v = self.to_json();
        mask_strings(&mut v, &|t| self.masked(t));
        if self.opaque_method {
            v["method"] = json!(opaque(&self.method));
        }
        if self.opaque_url {
            v["url"] = json!(opaque(&self.url));
        }
        if self.opaque_body {
            v["body"] = json!(opaque(&self.body));
        }
        if self.opaque_parent {
            v["parent"] = json!(opaque(&self.parent));
        }
        if self.opaque_headers || self.opaque_header_keys {
            v["headers"] = json!(
                self.headers
                    .iter()
                    .map(|(k, val)| json!([
                        if self.opaque_header_keys {
                            opaque(k)
                        } else {
                            self.masked(k)
                        },
                        if self.opaque_headers {
                            opaque(val)
                        } else {
                            self.masked(val)
                        }
                    ]))
                    .collect::<Vec<_>>()
            );
        }
        v
    }

    /// A field as a script reads it: masked text, or a derived `Secret` once re-encoded.
    fn read_field(&self, text: &str, opaque_field: bool) -> Dynamic {
        if opaque_field {
            Dynamic::from(Secret {
                masked: opaque(text),
                value: text.to_owned(),
                reference: String::new(),
                kind: String::new(),
            })
        } else {
            self.masked(text).into()
        }
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut v = json!({
            "method": self.method,
            "url": self.url,
            "headers": self.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "body": self.body,
            "parent": self.parent,
        });
        if self.body_base64 {
            v["body_base64"] = json!(true);
        }
        if self.recorded {
            v["recorded"] = json!(true);
            if !self.placeholders.is_empty() {
                v["placeholders"] = json!(self.placeholders);
            }
        }
        v
    }

    fn set_header(&mut self, name: &str, value: &str) {
        let mut done = false;
        self.headers.retain_mut(|(k, v)| {
            if !k.eq_ignore_ascii_case(name) {
                return true;
            }
            if done {
                return false;
            }
            done = true;
            *v = value.to_owned();
            true
        });
        if !done {
            self.headers.push((name.to_owned(), value.to_owned()));
        }
    }

    fn header(&self, name: &str) -> String {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn masked_url(&self) -> String {
        if self.opaque_url {
            opaque(&self.url)
        } else {
            self.masked(&self.url)
        }
    }

    fn parsed(&self) -> RResult<url::Url> {
        url::Url::parse(&self.url)
            .map_err(|e| usage(format!("request url {:?}: {e}", self.masked_url())))
    }

    fn set_path(&mut self, p: &str) -> RResult<()> {
        const DUMMY_ORIGIN: &str = "http://kage-ph-origin.invalid";
        fn placeholder_len(s: &str) -> Option<usize> {
            let rest = s.strip_prefix("{{")?;
            let mut len = 0;
            for (i, c) in rest.char_indices() {
                if c == '}' {
                    return (rest[i..].starts_with("}}") && len > 0).then_some(2 + i + 2);
                }
                if c == '{' || c.is_whitespace() {
                    return None;
                }
                len += c.len_utf8();
            }
            None
        }
        self.opaque_url |= self.is_tainted();
        let trimmed = self.url.trim();
        let mut next_idx = 0usize;
        let mut make_sentinel = |lower_only: bool| -> String {
            loop {
                let s = if lower_only {
                    format!("kgph{next_idx}end")
                } else {
                    format!("__KGPH{next_idx}__")
                };
                next_idx += 1;
                if !trimmed.contains(&s) && !p.contains(&s) {
                    return s;
                }
            }
        };
        let mut swaps: Vec<(String, String)> = Vec::new();
        let mut swap_placeholders = |input: &str, lower_only: bool| -> String {
            if !input.contains("{{") {
                return input.to_owned();
            }
            let mut out = String::with_capacity(input.len());
            let mut i = 0;
            while i < input.len() {
                if input[i..].starts_with("{{")
                    && let Some(len) = placeholder_len(&input[i..])
                {
                    let ph = &input[i..i + len];
                    let sentinel = make_sentinel(lower_only);
                    out.push_str(&sentinel);
                    swaps.push((sentinel, ph.to_owned()));
                    i += len;
                    continue;
                }
                let ch = input[i..].chars().next().expect("non-empty slice");
                out.push(ch);
                i += ch.len_utf8();
            }
            out
        };
        let (origin_ph, url_rest) = if trimmed.starts_with("{{")
            && let Some(len) = placeholder_len(trimmed)
            && {
                let after = &trimmed[len..];
                after.is_empty()
                    || after.starts_with('/')
                    || after.starts_with('?')
                    || after.starts_with('#')
                    || (after.starts_with(':') && !after.starts_with("://"))
            } {
            (Some(&trimmed[..len]), &trimmed[len..])
        } else {
            (None, trimmed)
        };
        let url_swapped = match origin_ph {
            Some(_) => format!("{DUMMY_ORIGIN}{}", swap_placeholders(url_rest, false)),
            None => swap_placeholders(url_rest, true),
        };
        let path_swapped = swap_placeholders(p, false);
        let mut u = url::Url::parse(&url_swapped)
            .map_err(|e| usage(format!("request url {:?}: {e}", self.masked_url())))?;
        match path_swapped.split_once('?') {
            Some((path, q)) => {
                u.set_path(path);
                u.set_query(Some(q));
            }
            None => u.set_path(&path_swapped),
        }
        let mut out = u.to_string();
        if let Some(orig) = origin_ph
            && let Some(rest) = out.strip_prefix(DUMMY_ORIGIN)
        {
            out = format!("{orig}{rest}");
        }
        for (sentinel, ph) in swaps {
            out = out.replace(&sentinel, &ph);
        }
        self.url = out;
        Ok(())
    }

    fn query_edit(&mut self, k: &str, v: Option<&str>) -> RResult<()> {
        self.opaque_url |= self.is_tainted();
        let mut u = self.parsed()?;
        let mut pairs: Vec<(String, String)> = u
            .query_pairs()
            .map(|(a, b)| (a.into_owned(), b.into_owned()))
            .filter(|(a, _)| a != k)
            .collect();
        if let Some(v) = v {
            pairs.push((k.to_owned(), v.to_owned()));
        }
        if pairs.is_empty() {
            u.set_query(None);
        } else {
            u.query_pairs_mut().clear().extend_pairs(pairs);
        }
        self.url = u.to_string();
        Ok(())
    }

    /// Refuses a text edit of a binary (`body_base64`) body.
    fn text_body(&self, f: &str) -> RResult<()> {
        if self.body_base64 {
            return Err(usage(format!(
                "{f}: the body is binary (body_base64); replace it with .body(...) first"
            )));
        }
        Ok(())
    }

    fn form_set(&mut self, k: &str, v: &str) -> RResult<()> {
        self.text_body("form_set")?;
        self.opaque_body |= self.is_tainted();
        let mut pairs: Vec<(String, String)> = form_urlencoded::parse(self.body.as_bytes())
            .map(|(a, b)| (a.into_owned(), b.into_owned()))
            .filter(|(a, _)| a != k)
            .collect();
        pairs.push((k.to_owned(), v.to_owned()));
        self.body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        if self.header("content-type").is_empty() {
            self.set_header("Content-Type", "application/x-www-form-urlencoded");
        }
        Ok(())
    }

    fn json_set(&mut self, path: &str, v: Value) -> RResult<()> {
        self.text_body("json_set")?;
        self.opaque_body |= self.is_tainted();
        let mut doc: Value = if self.body.trim().is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str(&self.body)
                .map_err(|e| usage(format!("json_set: body is not JSON: {e}")))?
        };
        let mut cur = &mut doc;
        let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
        for (i, seg) in segs.iter().enumerate() {
            let last = i + 1 == segs.len();
            cur = match cur {
                Value::Array(a) => {
                    let idx: usize = seg
                        .parse()
                        .map_err(|_| usage(format!("json_set: {seg:?} is not an index")))?;
                    if idx >= a.len() {
                        return Err(usage(format!("json_set: index {idx} out of range")));
                    }
                    &mut a[idx]
                }
                Value::Object(o) => o
                    .entry((*seg).to_owned())
                    .or_insert(Value::Object(Map::new())),
                other => {
                    *other = Value::Object(Map::new());
                    match other {
                        Value::Object(o) => o
                            .entry((*seg).to_owned())
                            .or_insert(Value::Object(Map::new())),
                        _ => unreachable!("just assigned an object"),
                    }
                }
            };
            if last {
                *cur = v.clone();
            }
        }
        if segs.is_empty() {
            doc = v;
        }
        self.body = doc.to_string();
        if self.header("content-type").is_empty() {
            self.set_header("Content-Type", "application/json");
        }
        Ok(())
    }

    fn raw(&self) -> RResult<String> {
        self.text_body("raw")?;
        let (target, host) = match url::Url::parse(&self.url) {
            Ok(u) => {
                let mut t = u.path().to_owned();
                if let Some(q) = u.query() {
                    t.push('?');
                    t.push_str(q);
                }
                let host = match (u.host_str(), u.port()) {
                    (Some(h), Some(p)) => format!("{h}:{p}"),
                    (Some(h), None) => h.to_owned(),
                    _ => String::new(),
                };
                (t, host)
            }
            Err(_) => (self.url.clone(), String::new()),
        };
        let mut out = format!("{} {target} HTTP/1.1\r\n", self.method);
        if self.header("host").is_empty() && !host.is_empty() {
            out.push_str(&format!("Host: {host}\r\n"));
        }
        for (k, v) in &self.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        // Raw text is sent as written: it states the length of the body it carries.
        if !self.body.is_empty()
            && self.header("content-length").is_empty()
            && self.header("transfer-encoding").is_empty()
        {
            out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        out.push_str("\r\n");
        out.push_str(&self.body);
        Ok(out)
    }
}

/// Every [`Secret`] inside `v` (arrays and maps included), as `(plaintext, mask)`.
/// A secret's plaintext with the forms the request setters write it in (form/query-encoded,
/// `%20` spaces, JSON-escaped), each with its mask.
pub(crate) fn secret_forms(plain: &str, mask: &str) -> Vec<(String, String)> {
    let form: String = form_urlencoded::byte_serialize(plain.as_bytes()).collect();
    let spaced = form.replace('+', "%20");
    let json = serde_json::to_string(plain).unwrap_or_default();
    let json = json
        .strip_prefix('"')
        .and_then(|j| j.strip_suffix('"'))
        .unwrap_or_default()
        .to_owned();
    let mut out: Vec<(String, String)> = Vec::new();
    for f in [plain.to_owned(), form, spaced, json] {
        if !f.is_empty() && !out.iter().any(|(o, _)| *o == f) {
            out.push((f, mask.to_owned()));
        }
    }
    out
}

/// The mask of a value that may hold a secret in any form (no length: see `taint_json`).
fn opaque(_text: &str) -> String {
    "‹derived›".to_owned()
}

/// Whether `v` holds a [`Secret`] anywhere (arrays, maps and requests included),
/// including empty secrets and tainted requests.
pub(crate) fn holds_secret(v: &Dynamic) -> bool {
    if v.read_lock::<Secret>().is_some() {
        return true;
    }
    if let Some(r) = v.read_lock::<Request>() {
        return r.is_tainted();
    }
    if let Some(a) = v.read_lock::<Array>() {
        return a.iter().any(holds_secret);
    }
    if let Some(m) = v.read_lock::<RMap>() {
        return m.values().any(holds_secret);
    }
    false
}

/// Whether writing `v` into a request field requires marking that field opaque: tainted
/// `Request`s may carry re-encoded secrets, compound `Array`/`Map` values serialize through
/// JSON, and empty or derived `Secret`s cannot be masked reliably without leaking emptiness
/// or structure.
fn needs_opaque(v: &Dynamic) -> bool {
    if let Some(s) = v.read_lock::<Secret>() {
        return s.value.is_empty() || s.reference.is_empty();
    }
    if let Some(r) = v.read_lock::<Request>() {
        return r.is_tainted();
    }
    if v.read_lock::<Array>().is_some() || v.read_lock::<RMap>().is_some() {
        return holds_secret(v);
    }
    false
}

pub(crate) fn collect_secrets(v: &Dynamic, out: &mut Vec<(String, String)>) {
    if let Some(s) = v.read_lock::<Secret>() {
        if !s.value.is_empty() {
            out.push((s.value.clone(), s.masked.clone()));
        }
    } else if let Some(r) = v.read_lock::<Request>() {
        out.extend(r.secrets.iter().cloned());
    } else if let Some(a) = v.read_lock::<Array>() {
        for x in a.iter() {
            collect_secrets(x, out);
        }
    } else if let Some(m) = v.read_lock::<RMap>() {
        for x in m.values() {
            collect_secrets(x, out);
        }
    }
}

fn mask_strings(v: &mut Value, f: &dyn Fn(&str) -> String) {
    match v {
        Value::String(s) => *s = f(s),
        Value::Array(a) => a.iter_mut().for_each(|x| mask_strings(x, f)),
        Value::Object(o) => o.values_mut().for_each(|x| mask_strings(x, f)),
        _ => {}
    }
}

fn json_path(v: &Value, path: &str) -> Value {
    let mut cur = v;
    for seg in path.split('.').filter(|s| !s.is_empty()) {
        cur = match cur {
            Value::Object(o) => match o.get(seg) {
                Some(x) => x,
                None => return Value::Null,
            },
            Value::Array(a) => match seg.parse::<usize>().ok().and_then(|i| a.get(i)) {
                Some(x) => x,
                None => return Value::Null,
            },
            _ => return Value::Null,
        };
    }
    cur.clone()
}

fn grep(text: &str, re: &str, ctx: INT) -> RResult<String> {
    let re = regex::Regex::new(re).map_err(|e| usage(format!("grep: {e}")))?;
    let ctx = usize::try_from(ctx.max(0)).unwrap_or(0);
    let lines: Vec<&str> = text.lines().collect();
    let mut keep = vec![false; lines.len()];
    let mut hit = vec![false; lines.len()];
    for (i, l) in lines.iter().enumerate() {
        if re.is_match(l) {
            hit[i] = true;
            for k in keep
                .iter_mut()
                .take((i + ctx + 1).min(lines.len()))
                .skip(i.saturating_sub(ctx))
            {
                *k = true;
            }
        }
    }
    let mut out = String::new();
    let mut prev: Option<usize> = None;
    for (i, l) in lines.iter().enumerate() {
        if !keep[i] {
            continue;
        }
        if prev.is_some_and(|p| p + 1 != i) {
            out.push_str("--\n");
        }
        out.push_str(&format!("{}{}{l}\n", i + 1, if hit[i] { ':' } else { '-' }));
        prev = Some(i);
    }
    Ok(out)
}

/// Registers the types and their methods; `caller` reaches registry functions.
/// A browser profile handle (`browser.profile(name)`); its methods call `browser.*`.
#[derive(Debug, Clone)]
pub struct Profile(pub String);

pub(crate) fn register(engine: &mut Engine, caller: &Caller) {
    // Profile: thin methods over the browser.* registry functions.
    engine.register_type_with_name::<Profile>("Profile");
    engine.register_get("name", |p: &mut Profile| p.0.clone());
    engine.register_fn("to_string", |p: &mut Profile| {
        format!("kage://profile/{}", p.0)
    });
    engine.register_fn("to_debug", |p: &mut Profile| format!("Profile({})", p.0));
    let call = |c: &Caller, f: &str, args: Value| -> RResult<Dynamic> {
        c(f, args).map(from_json).map_err(rhai_err)
    };
    let c = Arc::clone(caller);
    engine.register_fn("start", move |p: &mut Profile| {
        call(&c, "browser.start", json!({"name": p.0}))
    });
    let c = Arc::clone(caller);
    engine.register_fn("stop", move |p: &mut Profile| {
        call(&c, "browser.stop", json!({"name": p.0}))
    });
    let c = Arc::clone(caller);
    engine.register_fn("open", move |p: &mut Profile, url: &str| {
        call(&c, "browser.open", json!({"name": p.0, "url": url}))
    });
    let c = Arc::clone(caller);
    engine.register_fn("js", move |p: &mut Profile, js: &str| -> RResult<Dynamic> {
        let v = c("browser.eval", json!({"name": p.0, "js": js})).map_err(rhai_err)?;
        Ok(from_json_plain(
            v.get("value").cloned().unwrap_or(Value::Null),
        ))
    });
    let c = Arc::clone(caller);
    engine.register_fn("cookies", move |p: &mut Profile| -> RResult<Dynamic> {
        let v = c("browser.cookies", json!({"name": p.0})).map_err(rhai_err)?;
        Ok(from_json_plain(
            v.get("items").cloned().unwrap_or(Value::Null),
        ))
    });
    let c = Arc::clone(caller);
    // Profile methods call the registry directly, past the engine's secret policy: a Secret
    // would reach the browser as plaintext.
    engine.register_fn("set_cookies", move |p: &mut Profile, v: Array| {
        if v.iter().any(holds_secret) {
            return Err(super::secret_refused("browser.set_cookies"));
        }
        let arr = Value::Array(v.iter().map(|d| to_json(d, Mode::Arg)).collect());
        call(
            &c,
            "browser.set_cookies",
            json!({"name": p.0, "cookies": arr}),
        )
    });
    let c = Arc::clone(caller);
    engine.register_fn("storage", move |p: &mut Profile, origin: &str| {
        c("browser.storage", json!({"name": p.0, "origin": origin}))
            .map(from_json_plain)
            .map_err(rhai_err)
    });
    let c = Arc::clone(caller);
    engine.register_fn("screenshot", move |p: &mut Profile| {
        call(&c, "browser.shot", json!({"name": p.0}))
    });
    let c = Arc::clone(caller);
    engine.register_fn("cdp", move |p: &mut Profile, method: &str, params: RMap| {
        let params = Dynamic::from_map(params);
        if holds_secret(&params) {
            return Err(super::secret_refused("browser.cdp"));
        }
        let params = to_json(&params, Mode::Arg);
        c(
            "browser.cdp",
            json!({"name": p.0, "method": method, "params": params, "page": true}),
        )
        .map(from_json_plain)
        .map_err(rhai_err)
    });

    engine.register_type_with_name::<Namespace>("Namespace");
    engine.register_fn("to_string", |n: &mut Namespace| n.0.to_string());
    engine.register_fn("to_debug", |n: &mut Namespace| n.0.to_string());

    // Exchange
    engine.register_type_with_name::<Exchange>("Exchange");
    engine.register_get("id", |e: &mut Exchange| e.id());
    engine.register_get("url", |e: &mut Exchange| s_of(&e.0, &["url"]));
    engine.register_get("method", |e: &mut Exchange| s_of(&e.0, &["method", "m"]));
    engine.register_get("m", |e: &mut Exchange| s_of(&e.0, &["method", "m"]));
    engine.register_get("status", |e: &mut Exchange| i_of(&e.0, &["status", "s"]));
    engine.register_get("len", |e: &mut Exchange| i_of(&e.0, &["len", "resp_len"]));
    engine.register_get("tag", |e: &mut Exchange| s_of(&e.0, &["tag"]));
    engine.register_get("parent", |e: &mut Exchange| {
        s_of(&e.0, &["parent", "parent_id"])
    });
    engine.register_get("ts", |e: &mut Exchange| i_of(&e.0, &["ts", "t"]));
    engine.register_get("ct", |e: &mut Exchange| s_of(&e.0, &["ct", "content_type"]));
    engine.register_get("origin", |e: &mut Exchange| s_of(&e.0, &["origin", "o"]));
    engine.register_get("host", |e: &mut Exchange| {
        let h = s_of(&e.0, &["host"]);
        if !h.is_empty() {
            return h;
        }
        url::Url::parse(&s_of(&e.0, &["url"]))
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default()
    });
    engine.register_get("handle", |e: &mut Exchange| format!("kage://ex/{}", e.id()));
    engine.register_indexer_get(|e: &mut Exchange, k: &str| {
        from_json(e.0.get(k).cloned().unwrap_or(Value::Null))
    });
    engine.register_fn("to_map", |e: &mut Exchange| {
        from_json(Value::Object(e.0.clone()))
    });
    engine.register_fn("to_string", |e: &mut Exchange| {
        format!(
            "kage://ex/{} {} {} {}",
            e.id(),
            s_of(&e.0, &["method", "m"]),
            s_of(&e.0, &["url"]),
            i_of(&e.0, &["status", "s"])
        )
    });
    engine.register_fn("to_debug", |e: &mut Exchange| {
        format!("Exchange({})", e.id())
    });
    for part in ["req", "resp"] {
        let c = Arc::clone(caller);
        engine.register_get(part, move |e: &mut Exchange| -> RResult<Message> {
            let v = c("history.message", json!({"id": e.id(), "part": part})).map_err(rhai_err)?;
            match v {
                Value::Object(m) => Ok(Message(m)),
                _ => Err(usage("history.message returned no message")),
            }
        });
    }
    let c = Arc::clone(caller);
    engine.register_fn("to_req", move |e: &mut Exchange| -> RResult<Request> {
        match c("history.request", json!({"id": e.id()})).map_err(rhai_err)? {
            Value::Object(m) => Ok(Request::from_json(&m)),
            _ => Err(usage("history.request returned no request")),
        }
    });

    // Message
    engine.register_type_with_name::<Message>("Message");
    engine.register_get("head", |m: &mut Message| s_of(&m.0, &["head"]));
    engine.register_get("status", |m: &mut Message| i_of(&m.0, &["status"]));
    engine.register_get("body", |m: &mut Message| s_of(&m.0, &["body"]));
    engine.register_get("body_total", |m: &mut Message| i_of(&m.0, &["body_total"]));
    engine.register_get("headers", |m: &mut Message| {
        from_json(
            m.0.get("headers")
                .cloned()
                .unwrap_or(Value::Array(Vec::new())),
        )
    });
    engine.register_fn("header", |m: &mut Message, name: &str| -> String {
        if let Some(Value::Array(hs)) = m.0.get("headers") {
            for h in hs {
                if let Value::Array(kv) = h
                    && kv.len() == 2
                    && kv[0].as_str().is_some_and(|k| k.eq_ignore_ascii_case(name))
                {
                    return kv[1].as_str().unwrap_or_default().to_owned();
                }
            }
        }
        String::new()
    });
    engine.register_fn("body_text", |m: &mut Message| s_of(&m.0, &["body"]));
    let c = Arc::clone(caller);
    engine.register_fn(
        "body_text",
        move |m: &mut Message, range: &str| -> RResult<String> {
            let v = c(
                "history.body",
                json!({"id": s_of(&m.0, &["id"]), "part": s_of(&m.0, &["part"]), "range": range}),
            )
            .map_err(rhai_err)?;
            Ok(v.get("data")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned())
        },
    );
    engine.register_fn("grep", |m: &mut Message, re: &str| {
        grep(
            &format!("{}\n\n{}", s_of(&m.0, &["head"]), s_of(&m.0, &["body"])),
            re,
            0,
        )
    });
    engine.register_fn("grep", |m: &mut Message, re: &str, ctx: INT| {
        grep(
            &format!("{}\n\n{}", s_of(&m.0, &["head"]), s_of(&m.0, &["body"])),
            re,
            ctx,
        )
    });
    engine.register_fn("json", |m: &mut Message| -> RResult<Dynamic> {
        let v: Value = serde_json::from_str(&s_of(&m.0, &["body"]))
            .map_err(|e| usage(format!("json: body is not JSON: {e}")))?;
        Ok(from_json_plain(v))
    });
    engine.register_fn("json", |m: &mut Message, path: &str| -> RResult<Dynamic> {
        let v: Value = serde_json::from_str(&s_of(&m.0, &["body"]))
            .map_err(|e| usage(format!("json: body is not JSON: {e}")))?;
        Ok(from_json_plain(json_path(&v, path)))
    });
    engine.register_fn("to_map", |m: &mut Message| {
        from_json(Value::Object(m.0.clone()))
    });
    engine.register_fn("to_string", |m: &mut Message| s_of(&m.0, &["head"]));

    // Request
    engine.register_type_with_name::<Request>("Request");
    engine.register_fn("request", |method: &str, url: &str| Request {
        method: method.to_uppercase(),
        url: url.to_owned(),
        ..Request::default()
    });
    engine.register_fn("request", |m: RMap| {
        let mut r = Request::from_json(&super::convert::map_to_json(&m, Mode::Arg));
        if m.get("method").is_some_and(needs_opaque) {
            r.opaque_method = true;
        }
        if m.get("url").is_some_and(needs_opaque) {
            r.opaque_url = true;
        }
        if m.get("body").is_some_and(needs_opaque) {
            r.opaque_body = true;
        }
        if m.get("parent").is_some_and(needs_opaque) || m.get("parent_id").is_some_and(needs_opaque)
        {
            r.opaque_parent = true;
        }
        if let Some(h) = m.get("headers") {
            let mut hdr_key_opaque = false;
            let mut hdr_val_opaque = false;
            if let Some(a) = h.read_lock::<Array>() {
                for item in a.iter() {
                    if let Some(kv) = item.read_lock::<Array>()
                        && kv.len() == 2
                    {
                        hdr_key_opaque |= needs_opaque(&kv[0]);
                        hdr_val_opaque |= needs_opaque(&kv[1]);
                    } else if let Some(o) = item.read_lock::<RMap>() {
                        hdr_key_opaque |= o.get("name").is_some_and(needs_opaque);
                        hdr_val_opaque |= o.get("value").is_some_and(needs_opaque)
                            || o.values().any(needs_opaque);
                    } else if holds_secret(item) {
                        hdr_key_opaque = true;
                        hdr_val_opaque = true;
                    }
                }
            } else if let Some(o) = h.read_lock::<RMap>() {
                hdr_val_opaque |= o.values().any(needs_opaque);
            } else if holds_secret(h) {
                hdr_key_opaque = true;
                hdr_val_opaque = true;
            }
            if hdr_key_opaque {
                r.opaque_header_keys = true;
            }
            if hdr_val_opaque {
                r.opaque_headers = true;
            }
        }
        r.taint(&Dynamic::from_map(m));
        r
    });
    // Getters mask the secrets put into the request: a Secret is sent, never read back.
    engine.register_get("method", |r: &mut Request| {
        r.read_field(&r.method, r.opaque_method)
    });
    engine.register_get("url", |r: &mut Request| r.read_field(&r.url, r.opaque_url));
    engine.register_get("body", |r: &mut Request| {
        r.read_field(&r.body, r.opaque_body)
    });
    engine.register_get("parent", |r: &mut Request| {
        r.read_field(&r.parent, r.opaque_parent)
    });
    engine.register_get("body_base64", |r: &mut Request| r.body_base64);
    engine.register_get("headers", |r: &mut Request| {
        Dynamic::from_array(
            r.headers
                .iter()
                .map(|(k, v)| {
                    Dynamic::from_array(vec![
                        r.read_field(k, r.opaque_header_keys),
                        r.read_field(v, r.opaque_headers),
                    ])
                })
                .collect::<Array>(),
        )
    });
    engine.register_fn("header", |r: &mut Request, n: &str| {
        let val = r.header(n);
        r.read_field(&val, r.opaque_headers)
    });
    engine.register_fn("set_header", |r: &mut Request, n: &str, v: Dynamic| {
        r.taint(&v);
        if needs_opaque(&v) {
            r.opaque_headers = true;
        }
        let t = value_text(&v);
        r.own(&t);
        r.set_header(n, &t);
        r.clone()
    });
    engine.register_fn("add_header", |r: &mut Request, n: &str, v: Dynamic| {
        r.taint(&v);
        if needs_opaque(&v) {
            r.opaque_headers = true;
        }
        let t = value_text(&v);
        r.own(&t);
        r.headers.push((n.to_owned(), t));
        r.clone()
    });
    engine.register_fn("del_header", |r: &mut Request, n: &str| {
        r.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(n));
        r.clone()
    });
    engine.register_fn("method", |r: &mut Request, m: &str| {
        r.method = m.to_uppercase();
        r.clone()
    });
    engine.register_fn("url", |r: &mut Request, u: &str| {
        r.own(u);
        r.url = u.to_owned();
        r.clone()
    });
    engine.register_fn("path", |r: &mut Request, p: &str| -> RResult<Request> {
        r.own(p);
        r.set_path(p)?;
        Ok(r.clone())
    });
    engine.register_fn(
        "query_set",
        |r: &mut Request, k: &str, v: Dynamic| -> RResult<Request> {
            r.taint(&v);
            let t = value_text(&v);
            r.own(&t);
            r.query_edit(k, Some(&t))?;
            Ok(r.clone())
        },
    );
    engine.register_fn(
        "query_del",
        |r: &mut Request, k: &str| -> RResult<Request> {
            r.query_edit(k, None)?;
            Ok(r.clone())
        },
    );
    engine.register_fn(
        "form_set",
        |r: &mut Request, k: &str, v: Dynamic| -> RResult<Request> {
            r.text_body("form_set")?;
            r.taint(&v);
            let t = value_text(&v);
            r.own(&t);
            r.form_set(k, &t)?;
            Ok(r.clone())
        },
    );
    engine.register_fn(
        "json_set",
        |r: &mut Request, path: &str, v: Dynamic| -> RResult<Request> {
            r.text_body("json_set")?;
            r.taint(&v);
            let j = to_json(&v, Mode::Arg);
            r.own(&j.to_string());
            r.json_set(path, j)?;
            Ok(r.clone())
        },
    );
    engine.register_fn("body", |r: &mut Request, b: Dynamic| {
        r.taint(&b);
        if needs_opaque(&b) {
            r.opaque_body = true;
        }
        r.body = value_text(&b);
        r.body_base64 = false;
        let t = r.body.clone();
        r.own(&t);
        r.clone()
    });
    // A request carrying secrets is a Secret as raw text: sendable, printed masked.
    engine.register_fn("raw", |r: &mut Request| -> RResult<Dynamic> {
        let raw = r.raw()?;
        // Raw text loses which placeholders are the target's: one it wrote would be filled in.
        if let Some(p) = r.foreign_placeholder(&raw) {
            return Err(usage(format!(
                "raw: the recorded request holds {}, written by the target; send the Request itself (its placeholders stay as written)",
                r.masked(&p)
            )));
        }
        if !r.is_tainted() {
            return Ok(raw.into());
        }
        Ok(Dynamic::from(Secret {
            // The URL is parsed again: a secret in it may come out re-encoded.
            masked: opaque(&raw),
            value: raw,
            reference: String::new(),
            kind: String::new(),
        }))
    });
    engine.register_fn("to_map", |r: &mut Request| from_json(r.to_json_masked()));
    engine.register_fn("to_string", |r: &mut Request| {
        let method = if r.opaque_method {
            opaque(&r.method)
        } else {
            r.masked(&r.method)
        };
        let url = if r.opaque_url {
            opaque(&r.url)
        } else {
            r.masked(&r.url)
        };
        format!("{method} {url}")
    });

    // Secret
    engine.register_type_with_name::<Secret>("Secret");
    engine.register_fn("to_string", |s: &mut Secret| s.masked.clone());
    engine.register_fn("to_debug", |s: &mut Secret| s.masked.clone());
    // A field of a derived result (`codec.bake(s, …)["data"]`): a Secret too, whatever it holds
    // or lacks (an error or `()` would answer a question about the secret).
    engine.register_indexer_get(|s: &mut Secret, k: &str| -> Dynamic {
        let field = serde_json::from_str::<Value>(&s.value)
            .ok()
            .and_then(|v| v.get(k).cloned())
            .unwrap_or(Value::Null);
        let text = match field {
            Value::String(t) => t,
            other => other.to_string(),
        };
        super::convert::from_json(super::convert::derived(text))
    });
    // A vault value's length is in its mask; a derived value's is withheld (the length of a
    // compression of secret + guess would spell the secret out).
    engine.register_fn("len", |s: &mut Secret| -> RResult<INT> {
        if s.reference.is_empty() {
            return Err(usage("len: the length of a derived secret is withheld"));
        }
        Ok(INT::try_from(s.value.len()).unwrap_or(INT::MAX))
    });
    engine.register_fn("+", |a: &str, s: Secret| Secret {
        masked: format!("{a}{}", s.masked),
        value: format!("{a}{}", s.value),
        reference: String::new(),
        kind: String::new(),
    });
    engine.register_fn("+", |s: Secret, b: &str| Secret {
        masked: format!("{}{b}", s.masked),
        value: format!("{}{b}", s.value),
        reference: String::new(),
        kind: String::new(),
    });
    let c = Arc::clone(caller);
    engine.register_fn("reveal", move |s: &mut Secret| -> RResult<String> {
        if s.reference.is_empty() {
            return Err(usage(
                "reveal: a derived secret has no vault reference; reveal its parts",
            ));
        }
        let mut args = json!({"ref": s.reference});
        if !s.kind.is_empty() && s.reference.starts_with("secret:") {
            args["kind"] = json!(s.kind);
        }
        let v = c("vault.reveal", args).map_err(rhai_err)?;
        Ok(v.get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned())
    });
}

/// Text of a header/body value: secrets in plaintext (they are being sent).
fn value_text(v: &Dynamic) -> String {
    match to_json(v, Mode::Arg) {
        Value::String(s) => s,
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_secrets_leave_no_part_of_a_value() {
        let req = Request {
            secrets: vec![
                ("hunter2secret".into(), "<pw>".into()),
                ("token=h".into(), "<t>".into()),
            ],
            ..Request::default()
        };
        assert_eq!(req.masked("token=hunter2secret&a=1"), "<t>&a=1");
    }

    #[test]
    fn request_edits() {
        let mut r = Request {
            method: "GET".into(),
            url: "https://a.t/api/me?x=1".into(),
            ..Request::default()
        };
        r.set_path("/api/users/7").unwrap();
        assert_eq!(r.url, "https://a.t/api/users/7?x=1");
        r.query_edit("y", Some("2")).unwrap();
        r.query_edit("x", None).unwrap();
        assert_eq!(r.url, "https://a.t/api/users/7?y=2");
        r.json_set("user.role", json!("admin")).unwrap();
        assert_eq!(r.body, r#"{"user":{"role":"admin"}}"#);
        assert_eq!(r.header("content-type"), "application/json");
        r.set_header("X-A", "1");
        r.set_header("x-a", "2");
        assert_eq!(
            r.headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("x-a"))
                .count(),
            1
        );
        assert!(
            r.raw()
                .expect("text body")
                .starts_with("GET /api/users/7?y=2 HTTP/1.1\r\nHost: a.t\r\n")
        );
    }

    #[test]
    fn raw_states_body_length() {
        let mut r = Request {
            method: "POST".into(),
            url: "https://a.t/p".into(),
            body: "abc".into(),
            ..Request::default()
        };
        assert!(r.raw().expect("text").contains("Content-Length: 3\r\n"));
        r.body.clear();
        assert!(!r.raw().expect("text").contains("Content-Length"));
        r.set_header("Content-Length", "9");
        r.body = "abc".into();
        assert_eq!(r.raw().expect("text").matches("Content-Length").count(), 1);
    }

    #[test]
    fn request_body_base64_round_trips() {
        let m =
            json!({"method": "POST", "url": "https://a.t/", "body": "H4sI", "body_base64": true});
        let mut r = Request::from_json(m.as_object().expect("map"));
        assert!(r.body_base64);
        assert_eq!(r.to_json()["body_base64"], json!(true));
        assert!(r.raw().is_err(), "a binary body has no raw text");
        assert!(r.json_set("a", json!(1)).is_err());
        assert!(r.form_set("a", "1").is_err());
        r.body = "x".into();
        r.body_base64 = false;
        assert!(r.to_json().get("body_base64").is_none());
    }

    #[test]
    fn grep_with_context() {
        assert_eq!(grep("a\nb\nc", "b", 1).unwrap(), "1-a\n2:b\n3-c\n");
    }
}

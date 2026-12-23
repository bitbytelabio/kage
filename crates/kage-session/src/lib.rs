//! Personas: named identities (headers plus a cookie jar) applied to replayed, intruder and
//! authorization-matrix requests. A persona learns from the traffic bound to it and refreshes
//! itself with a login macro, once per expiry however many requests notice it
//! (singleflight).

#![forbid(unsafe_code)]

pub mod authz;
pub mod recorder;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

/// Statuses that trigger a refresh when a persona sets none.
pub const DEFAULT_REFRESH_ON: [u16; 3] = [401, 419, 440];

/// How long after a refresh no answer starts another: a test of what a persona may not do is
/// denied again and again, and each denial would sign it in once more.
pub const REFRESH_REST: Duration = Duration::from_secs(30);

/// One cookie of a persona's jar (RFC 6265 storage model, simplified).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionCookie {
    pub name: String,
    pub value: String,
    /// Lowercase domain without a leading dot.
    pub domain: String,
    /// Sent to `domain` only, not its subdomains.
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    /// Unix seconds; `None` for a session cookie.
    pub expires: Option<i64>,
}

/// What a persona sends: extra headers and cookies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersonaState {
    /// Sent to every host.
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<SessionCookie>,
    /// The `Authorization` learned from traffic to each site (registrable domain, or address),
    /// sent to that site only: a page also talks to hosts that must not get the target's token,
    /// and their own must not reach the target.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub authorization: BTreeMap<String, String>,
}

impl PersonaState {
    /// Replaces `Cookie` and this state's header names in `headers` with its headers and its
    /// cookies matching `url`.
    pub fn apply(&self, url: &Url, headers: &mut Vec<(String, String)>) {
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case("cookie") && !self.sets_header(n));
        headers.extend(
            self.headers_for(Some(url))
                .map(|(n, v)| (n.to_owned(), v.to_owned())),
        );
        if let Some(cookie) = cookie_header(&self.cookies, url) {
            headers.push(("Cookie".to_owned(), cookie));
        }
    }

    /// Whether the persona decides what header `name` says (`Cookie` aside).
    fn sets_header(&self, name: &str) -> bool {
        self.header_names().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// The names of the headers the persona sends, to some site or to all.
    pub fn header_names(&self) -> impl Iterator<Item = &str> {
        let learned = !self.authorization.is_empty() && self.explicit(AUTHORIZATION).is_none();
        self.headers
            .iter()
            .map(|(n, _)| n.as_str())
            .chain(learned.then_some(AUTHORIZATION))
    }

    fn explicit(&self, name: &str) -> Option<&str> {
        let found = self
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name));
        found.map(|(_, v)| v.as_str())
    }

    /// The headers a request to `url` gets, without `Cookie`.
    fn headers_for(&self, url: Option<&Url>) -> impl Iterator<Item = (&str, &str)> {
        let learned = url.and_then(|u| self.authorization.get(&site_of(u)));
        self.headers
            .iter()
            .filter(move |(n, _)| learned.is_none() || !n.eq_ignore_ascii_case(AUTHORIZATION))
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .chain(learned.map(|v| (AUTHORIZATION, v.as_str())))
    }

    /// Whether the persona is somebody at `url`: it has a cookie or a learned `Authorization`
    /// for it. Headers for every host do not count.
    pub fn is_known_at(&self, url: &Url) -> bool {
        self.authorization.contains_key(&site_of(url))
            || cookie_header(&self.cookies, url).is_some()
    }

    /// Sets header `name` for every host; whether it changed. A new `Authorization` replaces the
    /// learned ones, which are older.
    pub fn set_header(&mut self, name: &str, value: &str) -> bool {
        let forgot = name.eq_ignore_ascii_case(AUTHORIZATION)
            && !std::mem::take(&mut self.authorization).is_empty();
        set_header(&mut self.headers, name, value) || forgot
    }

    fn learn_authorization(&mut self, url: &Url, value: &str) -> bool {
        let site = site_of(url);
        let known = self.authorization.get(&site).map(String::as_str);
        if known.or_else(|| self.explicit(AUTHORIZATION)) == Some(value) {
            return false;
        }
        self.authorization.insert(site, value.to_owned());
        true
    }

    /// Stores the `Set-Cookie` values a response from `url` sent (expired ones removed);
    /// whether the jar changed.
    pub fn learn_set_cookies(&mut self, url: &Url, set_cookie_values: &[&str]) -> bool {
        let mut changed = false;
        let insecure = !secure_origin(url);
        for raw in set_cookie_values {
            if let Some((c, delete)) = parse_set_cookie(raw, url, CookieUse::Jar) {
                // RFC 6265bis §5.7 "leave secure cookies alone": an insecure origin neither
                // overwrites nor deletes a Secure cookie of the same name and scope.
                if insecure && self.cookies.iter().any(|k| shadows_secure(k, &c)) {
                    continue;
                }
                if delete {
                    let before = self.cookies.len();
                    self.cookies.retain(|k| {
                        !(k.name == c.name && k.domain == c.domain && k.path == c.path)
                    });
                    changed |= self.cookies.len() != before;
                } else {
                    changed |= put_cookie(&mut self.cookies, c);
                }
            }
        }
        changed
    }
}

/// A login macro: a recorded exchange replayed to refresh the persona, and where its new
/// credentials are read from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshMacro {
    /// The login exchange (with `steps`: the last step's).
    pub exchange_id: String,
    /// Applied to that exchange's response (one-step macros).
    pub extract: Vec<Extraction>,
    /// A multi-step login (CSRF preflight, SSO hops, MFA): replayed in order with the
    /// persona's jar carried between steps; values captured by a step fill `{{var:NAME}}` in
    /// later steps. Empty: replay `exchange_id` alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<MacroStep>,
    /// A response matching this shows the persona is logged out (refresh it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged_out: Option<Indicator>,
    /// A response to the indicator's scope NOT matching this shows the persona is logged out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged_in: Option<Indicator>,
    /// A login driven in a browser instead of replayed requests (`steps`/`exchange_id` unused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserLogin>,
}

/// One request of a multi-step login macro.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MacroStep {
    /// The recorded exchange this step replays.
    pub exchange_id: String,
    /// Replaces the recorded URL (may hold `{{var:NAME}}`).
    pub url: Option<String>,
    /// Replaces the recorded body (may hold `{{var:NAME}}`).
    pub body: Option<String>,
    /// `Name: value` headers set on the request (values may hold `{{var:NAME}}`).
    pub set_headers: Vec<(String, String)>,
    /// Values read from this step's response into variables for later steps.
    pub capture: Vec<Capture>,
    /// Values written into the persona from this step's response.
    pub extract: Vec<Extraction>,
}

/// Longest wait a browser login step may set.
const MAX_BROWSER_WAIT_MS: u64 = 120_000;

/// A login driven in a browser profile: steps from a page load to a logged-in page, then the
/// cookies and storage values the persona sends afterwards.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserLogin {
    /// Browser profile (`browser.set`) the login runs in.
    pub profile: String,
    pub steps: Vec<BrowserStep>,
    /// The final URL must contain this (empty: not checked).
    pub success_url: String,
    /// This selector must match on the final page (empty: not checked).
    pub success_selector: String,
    /// Cookie domains harvested (empty: the hosts of the `goto` steps and their parents).
    pub cookie_domains: Vec<String>,
    /// Web storage values sent as headers.
    pub storage: Vec<StorageExtraction>,
}

/// One browser login step. Values may hold `{{acct:…}}`, `{{secret:…}}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BrowserStep {
    Goto {
        url: String,
    },
    Click {
        selector: String,
    },
    Fill {
        selector: String,
        value: String,
    },
    Select {
        selector: String,
        value: String,
    },
    Check {
        selector: String,
        #[serde(default = "yes")]
        checked: bool,
    },
    /// `Enter`, `Tab` or `Escape`.
    Press {
        key: String,
    },
    WaitFor {
        selector: String,
        #[serde(default)]
        timeout_ms: u64,
    },
    WaitUrl {
        contains: String,
        #[serde(default)]
        timeout_ms: u64,
    },
    Sleep {
        ms: u64,
    },
}

fn yes() -> bool {
    true
}

/// A web storage value of the logged-in page sent as a header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageExtraction {
    /// The page origin the value is read on (`https://app.example`).
    pub origin: String,
    /// `local` or `session`.
    pub area: String,
    pub key: String,
    /// JSON pointer into the stored JSON (empty: the whole value).
    pub pointer: String,
    pub header: String,
    /// `{}` is replaced by the value (`Bearer {}`).
    pub template: String,
}

impl Default for StorageExtraction {
    fn default() -> Self {
        Self {
            origin: String::new(),
            area: "local".to_owned(),
            key: String::new(),
            pointer: String::new(),
            header: String::new(),
            template: "{}".to_owned(),
        }
    }
}

impl StorageExtraction {
    /// The header this extraction sends for `raw`, the stored value: `pointer` (when set)
    /// reads into it as JSON (a string as is, anything else as JSON text), then `template`
    /// places it. `None` when `raw` is not JSON or `pointer` is not in it.
    pub fn header(&self, raw: &str) -> Option<(String, String)> {
        let value = if self.pointer.is_empty() {
            raw.to_owned()
        } else {
            let mut doc: serde_json::Value = serde_json::from_str(raw).ok()?;
            match doc.pointer_mut(&self.pointer)?.take() {
                serde_json::Value::String(t) => t,
                other => other.to_string(),
            }
        };
        Some((self.header.clone(), self.template.replace("{}", &value)))
    }
}

/// What a browser login yields for the persona.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserHarvest {
    pub cookies: Vec<SessionCookie>,
    pub headers: Vec<(String, String)>,
}

impl BrowserLogin {
    /// Checks the login can run: a profile, 1..=200 steps starting with `goto`, waits of at
    /// most 120 s, storage templates holding `{}`.
    pub fn validate(&self) -> Result<(), String> {
        if self.profile.trim().is_empty() {
            return Err("browser login needs a profile".to_owned());
        }
        if self.steps.is_empty() || self.steps.len() > 200 {
            return Err("browser login needs 1 to 200 steps".to_owned());
        }
        if !matches!(self.steps[0], BrowserStep::Goto { .. }) {
            return Err("a browser login starts with a goto step".to_owned());
        }
        for (i, s) in self.steps.iter().enumerate() {
            let wait = match s {
                BrowserStep::WaitFor { timeout_ms, .. }
                | BrowserStep::WaitUrl { timeout_ms, .. } => *timeout_ms,
                BrowserStep::Sleep { ms } => *ms,
                BrowserStep::Press { key }
                    if !matches!(key.as_str(), "Enter" | "Tab" | "Escape") =>
                {
                    return Err(format!("step {}: press takes Enter, Tab or Escape", i + 1));
                }
                _ => 0,
            };
            if wait > MAX_BROWSER_WAIT_MS {
                return Err(format!(
                    "step {}: waits at most {MAX_BROWSER_WAIT_MS} ms",
                    i + 1
                ));
            }
        }
        for s in &self.storage {
            if s.header.trim().is_empty() || s.key.is_empty() {
                return Err("storage extractions need a key and a header".to_owned());
            }
            if !matches!(s.area.as_str(), "local" | "session") {
                return Err(format!("storage area {:?} is local or session", s.area));
            }
            if !s.template.contains("{}") {
                return Err(format!(
                    "storage template {:?} must contain {{}}",
                    s.template
                ));
            }
        }
        Ok(())
    }

    /// The `(domains, hosts)` [`harvest_cookies`] keeps the cookies of: `cookie_domains`, and
    /// the lowercase hosts of the `goto` steps. A `goto` URL is read as written: expand its
    /// placeholders first when it has some (a host that does not parse is skipped).
    pub fn cookie_hosts(&self) -> (Vec<String>, Vec<String>) {
        let hosts = self
            .steps
            .iter()
            .filter_map(|s| match s {
                BrowserStep::Goto { url } => Url::parse(url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_ascii_lowercase)),
                _ => None,
            })
            .collect();
        (self.cookie_domains.clone(), hosts)
    }
}

impl PersonaState {
    /// Takes a browser login's cookies (replacing same name, domain and path) and headers
    /// (replacing same name); how many changed.
    pub fn merge_harvest(&mut self, h: BrowserHarvest) -> usize {
        let mut changed = 0;
        for c in h.cookies {
            changed += usize::from(put_cookie(&mut self.cookies, c));
        }
        for (n, v) in &h.headers {
            changed += usize::from(self.set_header(n, v));
        }
        changed
    }
}

/// Whether cookie domain `cookie_domain` belongs to `host`: the host itself or a parent of it.
pub fn domain_covers(cookie_domain: &str, host: &str) -> bool {
    host.strip_suffix(cookie_domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// The browser's cookies (CDP `Network.Cookie` objects) a browser login keeps for its persona:
/// those of `domains` and their subdomains, else (no `domains`) those the `hosts` receive.
pub fn harvest_cookies(
    cdp_cookies: &serde_json::Value,
    domains: &[String],
    hosts: &[String],
) -> Vec<SessionCookie> {
    let domains: Vec<String> = domains
        .iter()
        .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
        .collect();
    cdp_cookies
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let raw_domain = c["domain"].as_str()?;
            let domain = raw_domain.trim_start_matches('.').to_ascii_lowercase();
            let keep = if domains.is_empty() {
                hosts.iter().any(|h| domain_covers(&domain, h))
            } else {
                domains.iter().any(|d| domain_covers(d, &domain))
            };
            if !keep {
                return None;
            }
            let expires = c["expires"].as_f64().filter(|e| *e > 0.0);
            Some(SessionCookie {
                name: c["name"].as_str()?.to_owned(),
                value: c["value"].as_str().unwrap_or_default().to_owned(),
                host_only: !raw_domain.starts_with('.'),
                domain,
                path: c["path"].as_str().unwrap_or("/").to_owned(),
                secure: c["secure"].as_bool().unwrap_or(false),
                expires: expires.map(|e| e as i64),
            })
        })
        .collect()
}

/// A variable captured from a macro step's response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub name: String,
    pub from: ExtractFrom,
}

/// A logged-in or logged-out test over a response: every set part must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Indicator {
    /// Statuses (any of).
    pub status: Vec<u16>,
    /// A regex over the response body.
    pub body: Option<String>,
    /// A regex over the response headers as `name: value` lines.
    pub header: Option<String>,
    /// Only responses whose URL contains this are tested (empty: all).
    pub url_contains: String,
}

impl Indicator {
    /// Whether the indicator applies to `url` at all.
    pub fn covers(&self, url: &str) -> bool {
        self.url_contains.is_empty() || url.contains(&self.url_contains)
    }

    /// Whether the response matches; an invalid regex never matches.
    pub fn matches(&self, status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
        if !self.status.is_empty() && !self.status.contains(&status) {
            return false;
        }
        if let Some(p) = &self.body
            && !Regex::new(p)
                .is_ok_and(|re| re.is_match(&kage_charset::decode(content_type(headers), body)))
        {
            return false;
        }
        if let Some(p) = &self.header {
            let text: String = headers.iter().map(|(n, v)| format!("{n}: {v}\n")).collect();
            if !Regex::new(p).is_ok_and(|re| re.is_match(&text)) {
                return false;
            }
        }
        true
    }

    /// The first invalid regex, if any.
    pub fn validate(&self) -> Result<(), String> {
        for p in self.body.iter().chain(self.header.iter()) {
            Regex::new(p).map_err(|e| format!("indicator regex {p:?}: {e}"))?;
        }
        Ok(())
    }
}

impl RefreshMacro {
    /// Whether a response to `url` shows the persona logged out by the indicators.
    pub fn logged_out_by(
        &self,
        url: &str,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
    ) -> bool {
        if let Some(out) = &self.logged_out
            && out.covers(url)
            && out.matches(status, headers, body)
        {
            return true;
        }
        if let Some(inn) = &self.logged_in
            && inn.covers(url)
            && !inn.matches(status, headers, body)
        {
            return true;
        }
        false
    }
}

/// The Content-Type of response `headers` (`""` when none).
fn content_type(headers: &[(String, String)]) -> &str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map_or("", |(_, v)| v.as_str())
}

/// The value `from` selects in a response (see [`ExtractFrom`]).
pub fn read_value(
    from: &ExtractFrom,
    headers: &[(String, String)],
    body: &[u8],
    url: &Url,
) -> Result<Option<String>, String> {
    Ok(match from {
        ExtractFrom::SetCookie { name } => {
            let mut live: Vec<SessionCookie> = Vec::new();
            for (_, v) in headers
                .iter()
                .filter(|(h, _)| h.eq_ignore_ascii_case("set-cookie"))
            {
                let Some((c, delete)) = parse_set_cookie(v, url, CookieUse::Extract) else {
                    continue;
                };
                if c.name != *name {
                    continue;
                }
                live.retain(|k| !(k.domain == c.domain && k.path == c.path));
                if !delete {
                    live.push(c);
                }
            }
            live.pop().map(|c| c.value)
        }
        ExtractFrom::Header { name } => headers
            .iter()
            .find(|(h, _)| h.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone()),
        ExtractFrom::BodyRegex { pattern } => {
            let re = Regex::new(pattern).map_err(|e| format!("body_regex: {e}"))?;
            re.captures(&kage_charset::decode(content_type(headers), body))
                .and_then(|c| c.get(1).map(|m| m.as_str().to_owned()))
        }
        ExtractFrom::JsonPointer { pointer } => serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.pointer(pointer).and_then(|x| match x {
                    serde_json::Value::Null => None,
                    serde_json::Value::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                })
            }),
    })
}

/// `text` with every `{{var:NAME}}` replaced by its captured value; an unknown name is an
/// error.
pub fn fill_vars(text: &str, vars: &HashMap<String, String>) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("{{var:") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 6..];
        let end = after
            .find("}}")
            .ok_or_else(|| "unterminated {{var:…}}".to_owned())?;
        let name = after[..end].trim();
        out.push_str(vars.get(name).ok_or_else(|| {
            format!("macro variable {name:?} was not captured by an earlier step")
        })?);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extraction {
    pub from: ExtractFrom,
    pub to: ExtractTo,
}

/// Where a value is read from in the macro's response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExtractFrom {
    /// A `Set-Cookie` of that name.
    SetCookie { name: String },
    /// A response header.
    Header { name: String },
    /// Capture group 1 of a regex over the body.
    BodyRegex { pattern: String },
    /// A JSON pointer (`/data/token`) into the body.
    JsonPointer { pointer: String },
}

/// Where an extracted value goes in the persona.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExtractTo {
    /// A host-only cookie for the macro's host.
    Cookie { name: String },
    /// A header; `{}` in `template` is replaced by the value.
    Header {
        name: String,
        #[serde(default = "default_template")]
        template: String,
    },
}

fn default_template() -> String {
    "{}".to_owned()
}

/// A persona as stored by the embedder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Persona {
    pub key: String,
    pub state: PersonaState,
    pub refresh: Option<RefreshMacro>,
    /// Statuses that trigger a refresh; empty means [`DEFAULT_REFRESH_ON`].
    pub refresh_on_status: Vec<u16>,
    /// Refreshes so far (kept across restarts by the embedder).
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    #[error("persona {0:?} not found")]
    NotFound(String),
    #[error("persona {key:?} refresh failed: {reason}")]
    Refresh { key: String, reason: String },
}

struct Slot {
    state: RwLock<PersonaState>,
    refresh: Option<RefreshMacro>,
    refresh_on: Vec<u16>,
    generation: AtomicU64,
    gate: tokio::sync::Mutex<()>,
    dirty: AtomicBool,
    /// Failed refresh runs so far; waiters on the gate see a failure they queued behind.
    failures: AtomicU64,
    /// Why the last refresh run failed.
    last_failure: Mutex<String>,
    /// When the last refresh run signed the persona in.
    refreshed_at: Mutex<Option<Instant>>,
}

/// The personas of a process, keyed by the embedder (`t<task>/<name>`), plus which capture
/// source tags they learn from.
#[derive(Default)]
pub struct Registry {
    inner: RwLock<HashMap<String, Arc<Slot>>>,
    tags: RwLock<HashMap<String, String>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("personas", &self.read().len())
            .finish_non_exhaustive()
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Arc<Slot>>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn slot(&self, key: &str) -> Option<Arc<Slot>> {
        self.read().get(key).cloned()
    }

    /// Adds or replaces a persona.
    pub fn upsert(&self, p: Persona) {
        let slot = Arc::new(Slot {
            state: RwLock::new(p.state),
            refresh: p.refresh,
            refresh_on: p.refresh_on_status,
            generation: AtomicU64::new(p.generation),
            gate: tokio::sync::Mutex::new(()),
            dirty: AtomicBool::new(false),
            failures: AtomicU64::new(0),
            last_failure: Mutex::new(String::new()),
            refreshed_at: Mutex::new(None),
        });
        self.inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(p.key, slot);
    }

    pub fn remove(&self, key: &str) {
        self.inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        self.unbind_key(key);
    }

    /// Removes every persona whose key starts with `prefix`, and their tag bindings.
    pub fn remove_prefix(&self, prefix: &str) {
        self.inner
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| !k.starts_with(prefix));
        self.tags
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, k| !k.starts_with(prefix));
    }

    /// The persona's state and generation.
    pub fn snapshot(&self, key: &str) -> Option<(PersonaState, u64)> {
        let slot = self.slot(key)?;
        let state = slot.state.read().unwrap_or_else(|e| e.into_inner()).clone();
        Some((state, slot.generation.load(Ordering::Acquire)))
    }

    /// Makes the traffic of capture source `tag` teach persona `key` (one persona per tag).
    pub fn bind_tag(&self, tag: &str, key: &str) {
        self.tags
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag.to_owned(), key.to_owned());
    }

    /// Stops every tag from teaching persona `key`.
    pub fn unbind_key(&self, key: &str) {
        self.tags
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, k| k != key);
    }

    /// The persona capture source `tag` teaches.
    pub fn key_for_tag(&self, tag: &str) -> Option<String> {
        self.tags
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tag)
            .cloned()
    }

    /// Capture source tags currently bound to persona `key`, sorted.
    pub fn tags_for(&self, key: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .tags
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, k)| k.as_str() == key)
            .map(|(tag, _)| tag.clone())
            .collect();
        out.sort();
        out
    }

    /// Replaces `Cookie` and the persona's header names in `headers` with the persona's
    /// headers and its cookies matching `url`. `false` when the persona does not exist.
    pub fn apply_headers(&self, key: &str, url: &Url, headers: &mut Vec<(String, String)>) -> bool {
        let Some(slot) = self.slot(key) else {
            return false;
        };
        slot.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .apply(url, headers);
        true
    }

    /// [`Self::apply_headers`] on a raw HTTP/1 request: the `Cookie` and persona header lines
    /// are dropped and the persona's lines added before the blank line; every other byte
    /// (order, case, line endings, duplicates) is kept. The headers and cookies are those for
    /// `to`, which the request is sent to, whatever host it names: a session never goes to
    /// another host, and a test of the `Host` header keeps its session. `None` when the persona
    /// does not exist or `raw` has no head.
    pub fn apply_raw_h1(&self, key: &str, to: &Url, raw: &[u8]) -> Option<Vec<u8>> {
        let slot = self.slot(key)?;
        let state = slot.state.read().unwrap_or_else(|e| e.into_inner());
        let (head_end, eol, lines) = head_lines(raw)?;
        let url = raw_h1_url(to, &lines);
        let mut out = Vec::with_capacity(raw.len() + 256);
        for (i, line) in lines.iter().enumerate() {
            if i > 0
                && let Some((n, _)) = split_header_bytes(line)
                && (n.eq_ignore_ascii_case(b"cookie")
                    || state
                        .header_names()
                        .any(|pn| pn.as_bytes().eq_ignore_ascii_case(n)))
            {
                continue;
            }
            out.extend_from_slice(line);
        }
        for (n, v) in state.headers_for(Some(&url)) {
            let n = sanitize_h1_header_token(n);
            let v = sanitize_h1_header_value(v);
            if n.is_empty() {
                continue;
            }
            out.extend_from_slice(format!("{n}: {v}").as_bytes());
            out.extend_from_slice(eol);
        }
        if let Some(cookie) = cookie_header(&state.cookies, &url) {
            let cookie = sanitize_h1_header_value(&cookie);
            out.extend_from_slice(format!("Cookie: {cookie}").as_bytes());
            out.extend_from_slice(eol);
        }
        out.extend_from_slice(&raw[head_end..]);
        Some(out)
    }

    /// [`Self::learn_response`] for a response to the raw HTTP/1 request `raw` sent to `to`.
    /// Does nothing when `raw` has no head or the persona does not exist.
    pub fn learn_raw_h1(&self, key: &str, to: &Url, raw: &[u8], set_cookie_values: &[&str]) {
        if set_cookie_values.is_empty() {
            return;
        }
        if let Some((_, _, lines)) = head_lines(raw) {
            self.learn_response(key, &raw_h1_url(to, &lines), set_cookie_values);
        }
    }

    /// Learns the `Authorization` header and the cookies a request sent to `url`.
    pub fn learn_request(&self, key: &str, url: &Url, headers: &[(String, String)]) {
        let Some(slot) = self.slot(key) else {
            return;
        };
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        let req_path = url.path();
        // As `cookie_header`: Secure cookies are sendable to https and loopback hosts.
        let https = secure_origin(url);
        let now = now_unix();
        let mut state = slot.state.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        for (n, v) in headers {
            if n.eq_ignore_ascii_case("authorization") {
                changed |= state.learn_authorization(url, v);
            } else if n.eq_ignore_ascii_case("cookie") {
                for pair in v.split(';') {
                    let Some((name, value)) = pair.split_once('=') else {
                        continue;
                    };
                    let name = name.trim();
                    if !name.is_empty() {
                        pairs.push((name, value.trim()));
                    }
                }
            }
        }
        // `cookie_header` order (longest path first, jar order on ties): the k-th `name=` pair
        // of the request is the k-th sendable jar cookie of that name. Existing cookies are
        // updated in place instead of gaining a host-only duplicate that sends twice.
        let mut done: Vec<&str> = Vec::new();
        for (i, &(name, first)) in pairs.iter().enumerate() {
            if done.contains(&name) {
                continue;
            }
            done.push(name);
            let mut idxs: Vec<usize> = (0..state.cookies.len())
                .filter(|&j| {
                    let c = &state.cookies[j];
                    c.name == name && sendable(c, &host, req_path, https, now)
                })
                .collect();
            if idxs.is_empty() {
                changed |= put_cookie(
                    &mut state.cookies,
                    SessionCookie {
                        name: name.to_owned(),
                        value: first.to_owned(),
                        domain: host.clone(),
                        host_only: true,
                        path: "/".to_owned(),
                        secure: false,
                        expires: None,
                    },
                );
                continue;
            }
            // Stable: jar order stays on equal path lengths, as in `cookie_header`.
            idxs.sort_by_key(|&j| std::cmp::Reverse(state.cookies[j].path.len()));
            let values = pairs[i..]
                .iter()
                .filter(|(n, _)| *n == name)
                .map(|(_, v)| *v);
            for (j, value) in idxs.into_iter().zip(values) {
                if state.cookies[j].value != value {
                    state.cookies[j].value = value.to_owned();
                    changed = true;
                }
            }
        }
        if changed {
            slot.dirty.store(true, Ordering::Release);
        }
    }

    /// Edits persona `key`'s state in place (marking it changed); `None` when it is unknown.
    pub fn update_state<R>(&self, key: &str, f: impl FnOnce(&mut PersonaState) -> R) -> Option<R> {
        let slot = self.slot(key)?;
        let r = f(&mut slot.state.write().unwrap_or_else(|e| e.into_inner()));
        slot.dirty.store(true, Ordering::Release);
        Some(r)
    }

    /// Learns the `Set-Cookie` values a response from `url` sent: new and changed cookies are
    /// stored, expired ones (`Max-Age<=0`, past `Expires`) removed.
    pub fn learn_response(&self, key: &str, url: &Url, set_cookie_values: &[&str]) {
        let Some(slot) = self.slot(key) else {
            return;
        };
        let changed = slot
            .state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .learn_set_cookies(url, set_cookie_values);
        if changed {
            slot.dirty.store(true, Ordering::Release);
        }
    }

    /// Refreshes persona `key` with `run` unless another refresh already happened since the
    /// caller saw `seen_generation`: concurrent callers share one run. Returns the generation
    /// after it.
    pub async fn refresh<F, Fut>(
        &self,
        key: &str,
        seen_generation: u64,
        run: F,
    ) -> Result<u64, SessionError>
    where
        F: FnOnce(PersonaState) -> Fut,
        Fut: Future<Output = Result<PersonaState, String>>,
    {
        let slot = self
            .slot(key)
            .ok_or_else(|| SessionError::NotFound(key.to_owned()))?;
        let failures = slot.failures.load(Ordering::Acquire);
        let _gate = slot.gate.lock().await;
        let current = slot.generation.load(Ordering::Acquire);
        if current != seen_generation {
            return Ok(current);
        }
        // The run this caller queued behind failed: share its answer instead of hammering the
        // login with one run per waiter.
        if slot.failures.load(Ordering::Acquire) != failures {
            let last = slot
                .last_failure
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            return Err(SessionError::Refresh {
                key: key.to_owned(),
                reason: format!("a concurrent refresh failed: {last}"),
            });
        }
        let base = slot.state.read().unwrap_or_else(|e| e.into_inner()).clone();
        let next = match run(base.clone()).await {
            Ok(next) => next,
            Err(reason) => {
                reason.clone_into(&mut slot.last_failure.lock().unwrap_or_else(|e| e.into_inner()));
                slot.failures.fetch_add(1, Ordering::AcqRel);
                return Err(SessionError::Refresh {
                    key: key.to_owned(),
                    reason,
                });
            }
        };
        // Traffic learned while the macro ran stays: only what the run changed is applied.
        merge(
            &base,
            next,
            &mut slot.state.write().unwrap_or_else(|e| e.into_inner()),
        );
        let generation = current + 1;
        *slot.refreshed_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        slot.generation.store(generation, Ordering::Release);
        slot.dirty.store(true, Ordering::Release);
        Ok(generation)
    }

    /// Whether an answer to persona `key` as it was at `generation` stands although it looks
    /// logged out: the persona signed in less than [`REFRESH_REST`] ago, so what was denied is
    /// denied to it.
    pub fn just_refreshed(&self, key: &str, generation: u64) -> bool {
        self.slot(key).is_some_and(|slot| {
            let at = *slot.refreshed_at.lock().unwrap_or_else(|e| e.into_inner());
            slot.generation.load(Ordering::Acquire) == generation
                && at.is_some_and(|at| at.elapsed() < REFRESH_REST)
        })
    }

    /// The personas changed since the last call, with their state and generation.
    pub fn take_dirty(&self) -> Vec<(String, PersonaState, u64)> {
        self.read()
            .iter()
            .filter(|(_, slot)| slot.dirty.swap(false, Ordering::AcqRel))
            .map(|(key, slot)| {
                (
                    key.clone(),
                    slot.state.read().unwrap_or_else(|e| e.into_inner()).clone(),
                    slot.generation.load(Ordering::Acquire),
                )
            })
            .collect()
    }

    pub fn refresh_macro(&self, key: &str) -> Option<RefreshMacro> {
        self.slot(key)?.refresh.clone()
    }

    /// Statuses that trigger a refresh of persona `key`.
    pub fn refresh_on(&self, key: &str) -> Vec<u16> {
        match self.slot(key) {
            Some(slot) if !slot.refresh_on.is_empty() => slot.refresh_on.clone(),
            Some(_) => DEFAULT_REFRESH_ON.to_vec(),
            None => Vec::new(),
        }
    }
}

/// Applies `ex` to `state` from a macro response (`headers`, `body`) of `url`; returns how
/// many values were extracted.
pub fn extract(
    headers: &[(String, String)],
    body: &[u8],
    ex: &[Extraction],
    url: &Url,
    state: &mut PersonaState,
) -> Result<usize, String> {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let mut n = 0;
    for e in ex {
        let value = read_value(&e.from, headers, body, url)?;
        let Some(value) = value else {
            continue;
        };
        match &e.to {
            ExtractTo::Cookie { name } => {
                put_cookie(
                    &mut state.cookies,
                    SessionCookie {
                        name: name.clone(),
                        value,
                        domain: host.clone(),
                        host_only: true,
                        path: "/".to_owned(),
                        secure: false,
                        expires: None,
                    },
                );
            }
            ExtractTo::Header { name, template } => {
                state.set_header(name, &template.replace("{}", &value));
            }
        }
        n += 1;
    }
    Ok(n)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The head end (after the last head line's EOL), the EOL and the head lines (EOL kept) of a
/// raw HTTP/1 message.
type RawHead<'a> = (usize, &'static [u8], Vec<&'a [u8]>);

/// [`RawHead`] of `raw`; `None` without a blank line.
fn head_lines(raw: &[u8]) -> Option<RawHead<'_>> {
    let (head_end, eol): (usize, &'static [u8]) = match (find(raw, b"\r\n\r\n"), find(raw, b"\n\n"))
    {
        (Some(a), Some(b)) if a <= b => (a + 2, b"\r\n"),
        (Some(a), None) => (a + 2, b"\r\n"),
        (_, Some(b)) => (b + 1, b"\n"),
        (None, None) => return None,
    };
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut rest = &raw[..head_end];
    while !rest.is_empty() {
        let end = find(rest, b"\n").map_or(rest.len(), |i| i + 1);
        lines.push(&rest[..end]);
        rest = &rest[end..];
    }
    Some((head_end, eol, lines))
}

fn sanitize_h1_header_token(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0' | ':'))
        .collect()
}

fn sanitize_h1_header_value(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

/// The URL of a raw HTTP/1 request sent to `to`: the path and query of its request target there.
fn raw_h1_url(to: &Url, lines: &[&[u8]]) -> Url {
    let line = String::from_utf8_lossy(lines.first().copied().unwrap_or_default());
    let target = line.split_ascii_whitespace().nth(1).unwrap_or_default();
    // `http://host/path`
    let path = match target.split_once("://") {
        Some((scheme, rest)) if !scheme.contains(['/', '?']) => {
            rest.find(['/', '?']).map_or("", |at| &rest[at..])
        }
        _ => target,
    };
    let slash = if path.starts_with('/') { "" } else { "/" };
    let path = if path.starts_with(['/', '?']) {
        path
    } else {
        ""
    };
    let origin = to.origin().ascii_serialization();
    Url::parse(&format!("{origin}{slash}{path}")).unwrap_or_else(|_| to.clone())
}

/// `name: value` of a head line (ASCII whitespace and line endings trimmed).
fn split_header_bytes(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&b| b == b':')?;
    let name = line[..colon].trim_ascii();
    if name.is_empty() {
        return None;
    }
    Some((name, line[colon + 1..].trim_ascii()))
}

/// Applies to `cur` what a refresh run changed from `base` to `next`: changed headers, new or
/// changed cookies, and removal of cookies the run dropped. Anything else `cur` learned
/// meanwhile is kept.
fn merge(base: &PersonaState, next: PersonaState, cur: &mut PersonaState) {
    let same_cookie = |a: &SessionCookie, b: &SessionCookie| {
        a.name == b.name && a.domain == b.domain && a.path == b.path
    };
    for gone in base
        .cookies
        .iter()
        .filter(|b| !next.cookies.iter().any(|n| same_cookie(b, n)))
    {
        cur.cookies.retain(|c| !same_cookie(c, gone));
    }
    for (n, v) in next.headers {
        let unchanged = base
            .headers
            .iter()
            .any(|(bn, bv)| bn.eq_ignore_ascii_case(&n) && *bv == v);
        if !unchanged {
            cur.set_header(&n, &v);
        }
    }
    for c in next.cookies {
        if !base.cookies.contains(&c) {
            put_cookie(&mut cur.cookies, c);
        }
    }
}

/// Sets header `name` (case-insensitive) to `value`; whether it changed.
fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) -> bool {
    match headers
        .iter_mut()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        Some((_, v)) if v == value => false,
        Some((_, v)) => {
            value.clone_into(v);
            true
        }
        None => {
            headers.push((name.to_owned(), value.to_owned()));
            true
        }
    }
}

/// Stores `c`, replacing the cookie with the same name, domain and path; whether it changed.
fn put_cookie(jar: &mut Vec<SessionCookie>, c: SessionCookie) -> bool {
    match jar
        .iter_mut()
        .find(|k| k.name == c.name && k.domain == c.domain && k.path == c.path)
    {
        Some(k) if *k == c => false,
        Some(k) => {
            *k = c;
            true
        }
        None => {
            jar.push(c);
            true
        }
    }
}

const AUTHORIZATION: &str = "Authorization";

/// The registrable domain of `url`'s host; the host itself when it has none (an address, a
/// single label).
fn site_of(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if is_ip_host(&host) {
        return host;
    }
    match psl::domain_str(&host) {
        Some(domain) => domain.to_owned(),
        None => host,
    }
}

fn is_ip_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>().is_ok()
}

/// Whether `domain` is a public suffix (Mozilla Public Suffix List; an unlisted TLD such as
/// `localhost` or `internal` is one through the list's `*` rule).
fn is_public_suffix(domain: &str) -> bool {
    psl::suffix(domain.as_bytes()).is_some_and(|s| s.as_bytes().len() == domain.len())
}

/// Whether `url` is a secure origin for cookies: `https`, or a loopback host (`localhost`,
/// `*.localhost`, a loopback IP), as browsers treat it.
fn secure_origin(url: &Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    match url.host() {
        Some(url::Host::Domain(d)) => {
            d.eq_ignore_ascii_case("localhost")
                || (d.len() > ".localhost".len()
                    && d.as_bytes()[d.len() - ".localhost".len()..]
                        .eq_ignore_ascii_case(b".localhost"))
        }
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether a cookie from an origin that is `secure` (or not) may be stored (RFC 6265bis §5.7):
/// `Secure` needs a secure origin, and the name prefixes add their own rules: `__Secure-`
/// needs `Secure`; `__Host-` also no `Domain` and `Path=/`; `__Http-` `Secure` and `HttpOnly`;
/// `__Host-Http-` both. Prefixes match in any ASCII case.
fn prefix_rules_hold(c: &cookie::Cookie<'_>, secure: bool) -> bool {
    let is_secure = c.secure() == Some(true);
    if is_secure && !secure {
        return false;
    }
    let name = c.name().as_bytes();
    let has = |p: &[u8]| name.len() >= p.len() && name[..p.len()].eq_ignore_ascii_case(p);
    let secure_ok = is_secure && secure;
    let host_ok = secure_ok && c.domain().is_none() && c.path() == Some("/");
    let http_only = c.http_only() == Some(true);
    let broken = (has(b"__Secure-") && !secure_ok)
        || (has(b"__Host-") && !host_ok)
        || (has(b"__Http-") && !(secure_ok && http_only))
        || (has(b"__Host-Http-") && !(host_ok && http_only));
    !broken
}

/// What a parsed `Set-Cookie` is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CookieUse {
    /// The persona's jar, which stores like a browser: `Secure` and the name prefixes need a
    /// secure origin ([`prefix_rules_hold`]).
    Jar,
    /// A login macro's explicit `set_cookie` extraction: the value as the server sent it.
    Extract,
}

/// The cookie of a `Set-Cookie` value from `url`, and whether it deletes the stored one.
fn parse_set_cookie(raw: &str, url: &Url, use_: CookieUse) -> Option<(SessionCookie, bool)> {
    let parsed = cookie::Cookie::parse(raw.trim().to_owned()).ok()?;
    if parsed.name().is_empty() {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let (domain, host_only) = match parsed.domain() {
        Some(d) => {
            let d = d.trim().trim_start_matches('.').to_ascii_lowercase();
            if d.is_empty() {
                (host, true)
            } else if is_ip_host(&host) || is_ip_host(&d) {
                if d == host {
                    (host, true)
                } else {
                    return None;
                }
            } else if is_public_suffix(&d) {
                // A public suffix (`com`, `co.uk`, `github.io`) scopes a cookie to every site
                // under it: only its own host may set it, host-only (RFC 6265 §5.3 step 5).
                if d == host {
                    (host, true)
                } else {
                    return None;
                }
            } else if host == d || host.ends_with(&format!(".{d}")) {
                (d, false)
            } else {
                // RFC 6265 §5.3 step 6: ignore cookies whose Domain does not domain-match the request host.
                return None;
            }
        }
        None => (host, true),
    };
    if use_ == CookieUse::Jar && !prefix_rules_hold(&parsed, secure_origin(url)) {
        return None;
    }
    let path = match parsed.path() {
        Some(p) if p.starts_with('/') => p.to_owned(),
        _ => default_path(url.path()),
    };
    let now = now_unix();
    let mut expires = parsed.expires_datetime().map(|t| t.unix_timestamp());
    let mut delete = expires.is_some_and(|e| e <= now);
    if let Some(age) = parsed.max_age() {
        let secs = age.whole_seconds();
        delete = secs <= 0;
        expires = Some(now.saturating_add(secs));
    }
    Some((
        SessionCookie {
            name: parsed.name().to_owned(),
            value: parsed.value().to_owned(),
            domain,
            host_only,
            path,
            secure: parsed.secure().unwrap_or(false),
            expires,
        },
        delete,
    ))
}

/// RFC 6265 default-path: the request path up to its last `/`.
fn default_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(i) => path[..i].to_owned(),
    }
}

/// Whether stored cookie `k` is a Secure cookie that new cookie `c` would overwrite: same
/// name, domains matching either way, and `k`'s path matching `c`'s.
fn shadows_secure(k: &SessionCookie, c: &SessionCookie) -> bool {
    let under = |a: &str, b: &str| {
        a.len() > b.len() && a.ends_with(b) && a.as_bytes()[a.len() - b.len() - 1] == b'.'
    };
    k.secure
        && k.name == c.name
        && (k.domain == c.domain || under(&k.domain, &c.domain) || under(&c.domain, &k.domain))
        && path_matches(&k.path, &c.path)
}

fn domain_matches(c: &SessionCookie, host: &str) -> bool {
    if c.host_only || is_ip_host(host) || is_ip_host(&c.domain) {
        return host == c.domain;
    }
    host == c.domain || host.ends_with(&format!(".{}", c.domain))
}

fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    if cookie_path == request_path {
        return true;
    }
    request_path.starts_with(cookie_path)
        && (cookie_path.ends_with('/') || request_path[cookie_path.len()..].starts_with('/'))
}

/// Whether `c` is sent on a request to `host`/`path` (RFC 6265 §5.4 retrieval).
fn sendable(c: &SessionCookie, host: &str, path: &str, https: bool, now: i64) -> bool {
    domain_matches(c, host)
        && path_matches(&c.path, path)
        && (!c.secure || https)
        && c.expires.is_none_or(|e| e > now)
}

/// The `Cookie` header value for `url`: matching, unexpired cookies, longest path first.
fn cookie_header(jar: &[SessionCookie], url: &Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    // Secure cookies go where they may be stored from: https and loopback hosts.
    let https = secure_origin(url);
    let now = now_unix();
    let mut sent: Vec<&SessionCookie> = jar
        .iter()
        .filter(|c| sendable(c, &host, url.path(), https, now))
        .collect();
    if sent.is_empty() {
        return None;
    }
    sent.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
    Some(
        sent.iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn indicator_reads_the_body_in_its_charset() {
        let i = Indicator {
            body: Some("café".into()),
            ..Indicator::default()
        };
        let headers = [(
            "Content-Type".to_owned(),
            "text/plain; charset=windows-1252".to_owned(),
        )];
        assert!(i.matches(200, &headers, b"caf\xe9"));
    }

    #[test]
    fn indicators_and_macro_variables() {
        let out = Indicator {
            body: Some("(?i)sign in".into()),
            ..Indicator::default()
        };
        let inn = Indicator {
            status: vec![200],
            header: Some("(?m)^x-user: ".into()),
            url_contains: "/api/".into(),
            ..Indicator::default()
        };
        let m = RefreshMacro {
            logged_out: Some(out),
            logged_in: Some(inn),
            ..RefreshMacro::default()
        };
        let h = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect::<Vec<_>>()
        };
        assert!(m.logged_out_by("https://t/home", 200, &[], b"Please Sign In"));
        assert!(
            !m.logged_out_by("https://t/home", 200, &[], b"hello"),
            "logged_in covers /api/ only"
        );
        assert!(
            m.logged_out_by("https://t/api/me", 200, &[], b"{}"),
            "no x-user header on an /api/ answer"
        );
        assert!(!m.logged_out_by("https://t/api/me", 200, &h(&[("x-user", "alice")]), b"{}"));
        assert!(
            m.logged_out_by("https://t/api/me", 302, &h(&[("x-user", "alice")]), b""),
            "status must match too"
        );
        assert!(
            Indicator {
                body: Some("(".into()),
                ..Indicator::default()
            }
            .validate()
            .is_err()
        );

        let vars: HashMap<String, String> = [("csrf".to_owned(), "t1".to_owned())].into();
        assert_eq!(
            fill_vars("a={{var:csrf}}&b={{ var:csrf }}", &vars).unwrap(),
            "a=t1&b={{ var:csrf }}"
        );
        assert_eq!(fill_vars("x{{var: csrf }}y", &vars).unwrap(), "xt1y");
        assert!(
            fill_vars("{{var:nope}}", &vars)
                .unwrap_err()
                .contains("nope")
        );
        assert!(fill_vars("{{var:csrf", &vars).is_err());
    }

    fn cookie(
        name: &str,
        domain: &str,
        host_only: bool,
        path: &str,
        secure: bool,
    ) -> SessionCookie {
        SessionCookie {
            name: name.to_owned(),
            value: "v".to_owned(),
            domain: domain.to_owned(),
            host_only,
            path: path.to_owned(),
            secure,
            expires: None,
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).expect("url")
    }

    #[test]
    fn cookie_domain_path_secure_matching() {
        let jar = vec![
            cookie("host", "app.test", true, "/", false),
            cookie("dom", "app.test", false, "/", false),
            cookie("api", "app.test", true, "/api", false),
            cookie("sec", "app.test", true, "/", true),
            SessionCookie {
                expires: Some(1),
                ..cookie("old", "app.test", true, "/", false)
            },
        ];
        assert_eq!(
            cookie_header(&jar, &url("https://app.test/api/x")).as_deref(),
            Some("api=v; host=v; dom=v; sec=v")
        );
        assert_eq!(
            cookie_header(&jar, &url("http://sub.app.test/apix")).as_deref(),
            Some("dom=v")
        );
        assert_eq!(cookie_header(&jar, &url("http://other.test/")), None);
    }

    /// The jar after `from` sent each of `set_cookies`.
    fn jar_after(from: &str, set_cookies: &[&str]) -> Vec<SessionCookie> {
        let mut st = PersonaState::default();
        st.learn_set_cookies(&url(from), set_cookies);
        st.cookies
    }

    #[test]
    fn public_suffix_domains_are_refused() {
        assert!(jar_after("https://a.example.co.uk/", &["x=1; Domain=co.uk"]).is_empty());
        assert!(jar_after("https://user.github.io/", &["x=1; Domain=github.io"]).is_empty());
        let jar = jar_after("https://user.github.io/", &["x=1; Domain=user.github.io"]);
        assert_eq!(jar.len(), 1);
        assert!(!jar[0].host_only);
        let jar = jar_after("https://github.io/", &["x=1; Domain=github.io"]);
        assert_eq!(jar.len(), 1);
        assert!(jar[0].host_only);
    }

    #[test]
    fn cookie_name_prefixes_and_secure_origins() {
        let https = "https://example.com/";
        let http = "http://example.com/";
        let stored = |from: &str, c: &str| !jar_after(from, &[c]).is_empty();
        for (c, want) in [
            ("__Host-sid=1; Secure; Path=/", true),
            ("__Host-sid=1; Secure; Path=/; Domain=example.com", false),
            ("__Host-sid=1; Secure; Path=/app", false),
            ("__Host-sid=1; Path=/", false),
            ("__secure-x=1", false),
            ("__secure-x=1; Secure", true),
            ("__Http-x=1; Secure", false),
            ("__Http-x=1; Secure; HttpOnly", true),
            ("__Host-Http-x=1; Secure; Path=/", false),
            ("__Host-Http-x=1; Secure; Path=/; HttpOnly", true),
        ] {
            assert_eq!(stored(https, c), want, "{c}");
        }
        assert!(!stored(http, "__Host-sid=1; Secure; Path=/"));
        assert!(!stored(http, "a=1; Secure"));
        assert!(stored("http://localhost/", "a=1; Secure"));
        assert!(stored("http://127.0.0.1/", "a=1; Secure"));
        // A Secure cookie stored from loopback goes back to it.
        let local = jar_after("http://localhost/", &["a=1; Secure"]);
        assert_eq!(
            cookie_header(&local, &url("http://localhost/x")).as_deref(),
            Some("a=1")
        );

        // An insecure origin leaves a Secure cookie of the same name alone.
        let mut st = PersonaState::default();
        st.learn_set_cookies(&url(https), &["sid=old; Secure"]);
        assert!(!st.learn_set_cookies(&url(http), &["sid=new"]));
        assert!(!st.learn_set_cookies(&url(http), &["sid=; Max-Age=0"]));
        assert_eq!(st.cookies.len(), 1);
        assert_eq!(st.cookies[0].value, "old");
    }

    #[test]
    fn apply_raw_h1_keeps_duplicate_transfer_encoding() {
        let reg = Registry::new();
        reg.upsert(Persona {
            key: "t1/admin".into(),
            state: PersonaState {
                headers: vec![("Authorization".into(), "Bearer A".into())],
                cookies: vec![cookie("sid", "app.test", true, "/", false)],
                ..PersonaState::default()
            },
            ..Persona::default()
        });
        let raw = b"POST /x HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\nCookie: old=1\r\nauthorization: Basic Zm9v\r\nTransfer-Encoding : identity\r\n\r\n0\r\n\r\n";
        let out = reg
            .apply_raw_h1("t1/admin", &url("http://app.test/"), raw)
            .expect("persona");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "POST /x HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding : identity\r\nAuthorization: Bearer A\r\nCookie: sid=v\r\n\r\n0\r\n\r\n"
        );
        assert!(
            reg.apply_raw_h1("missing", &url("http://app.test/"), raw)
                .is_none()
        );
    }

    #[test]
    fn learn_raw_h1_stores_set_cookie() {
        let reg = Registry::new();
        reg.upsert(Persona {
            key: "t1/a".into(),
            state: PersonaState {
                cookies: vec![SessionCookie {
                    value: "old".into(),
                    ..cookie("sid", "t", true, "/", false)
                }],
                ..PersonaState::default()
            },
            ..Persona::default()
        });
        let sid = |reg: &Registry| {
            let (state, _) = reg.snapshot("t1/a").expect("snapshot");
            state
                .cookies
                .iter()
                .find(|c| c.name == "sid")
                .map(|c| c.value.clone())
        };
        let at = url("http://t/");
        let raw = b"GET /x HTTP/1.1\r\nHost: t\r\n\r\n";
        reg.learn_raw_h1("t1/a", &at, raw, &["sid=new; Path=/"]);
        assert_eq!(sid(&reg).as_deref(), Some("new"));
        // The answer came from `t`, whatever host the request named.
        let raw = b"GET /x HTTP/1.1\r\nHost: bank.test\r\n\r\n";
        reg.learn_raw_h1("t1/a", &at, raw, &["sid=newer; Path=/"]);
        assert_eq!(sid(&reg).as_deref(), Some("newer"));
        let (state, _) = reg.snapshot("t1/a").expect("snapshot");
        assert_eq!(state.cookies.len(), 1, "{:?}", state.cookies);
        reg.learn_raw_h1("t1/a", &at, b"no head", &["sid=none; Path=/"]);
        assert_eq!(sid(&reg).as_deref(), Some("newer"));
    }

    /// Regression: a session followed the `Host` a raw request named, so a test of that header
    /// lost its session or was refused, and one that named another site took that site's.
    #[test]
    fn a_raw_request_carries_the_session_of_where_it_goes() {
        let reg = Registry::new();
        reg.upsert(Persona {
            key: "k".into(),
            state: PersonaState {
                cookies: vec![
                    cookie("sid", "app.test", true, "/", false),
                    cookie("bank", "bank.test", true, "/", false),
                ],
                ..PersonaState::default()
            },
            ..Persona::default()
        });
        let sent = |to: &str, raw: &str| {
            let out = reg
                .apply_raw_h1("k", &url(to), raw.as_bytes())
                .expect("persona");
            String::from_utf8(out).expect("utf8")
        };
        for head in [
            "GET /x HTTP/1.1\r\nHost: app.test\r\n",
            "GET /x HTTP/1.1\r\nHost: localhost\r\n",
            "GET /x HTTP/1.1\r\nHost: bank.test\r\n",
            "GET /x HTTP/1.1\r\nHost: app.test\r\nHost: bank.test\r\n",
            "GET /x HTTP/1.1\r\n",
            "GET /x HTTP/1.1\r\n:authority: bank.test\r\n",
            "GET http://169.254.169.254/latest HTTP/1.1\r\nHost: app.test\r\n",
            "GET //bank.test/ HTTP/1.1\r\nHost: app.test\r\n",
            "GET @bank.test/ HTTP/1.1\r\nHost: app.test\r\n",
        ] {
            assert_eq!(
                sent("https://app.test/", &format!("{head}\r\n")),
                format!("{head}Cookie: sid=v\r\n\r\n")
            );
        }
        let raw = "GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n";
        assert_eq!(sent("https://other.test/", raw), raw);
    }

    #[test]
    fn learning_and_extraction() {
        let reg = Registry::new();
        reg.upsert(Persona {
            key: "k".into(),
            ..Persona::default()
        });
        let u = url("https://app.test/login/form");
        reg.learn_request(
            "k",
            &u,
            &[
                ("Authorization".into(), "Bearer X".into()),
                ("Cookie".into(), "a=1; b=2".into()),
            ],
        );
        reg.learn_response(
            "k",
            &u,
            &["sid=s1; Path=/; Secure; HttpOnly", "a=; Max-Age=0; Path=/"],
        );
        let (state, generation) = reg.snapshot("k").expect("snapshot");
        assert_eq!(generation, 0);
        assert_eq!(state.authorization["app.test"], "Bearer X");
        let names: Vec<&str> = state.cookies.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["b", "sid"]);
        assert_eq!(reg.take_dirty().len(), 1);
        assert!(reg.take_dirty().is_empty());

        let mut st = PersonaState::default();
        let n = extract(
            &[("Set-Cookie".into(), "csrf=c9; Path=/".into())],
            br#"{"data":{"t":"B"}}"#,
            &[
                Extraction {
                    from: ExtractFrom::JsonPointer {
                        pointer: "/data/t".into(),
                    },
                    to: ExtractTo::Header {
                        name: "Authorization".into(),
                        template: "Bearer {}".into(),
                    },
                },
                Extraction {
                    from: ExtractFrom::SetCookie {
                        name: "csrf".into(),
                    },
                    to: ExtractTo::Cookie {
                        name: "csrf".into(),
                    },
                },
                Extraction {
                    from: ExtractFrom::BodyRegex {
                        pattern: "nomatch(.)".into(),
                    },
                    to: ExtractTo::Cookie { name: "x".into() },
                },
            ],
            &u,
            &mut st,
        )
        .expect("extract");
        assert_eq!(n, 2);
        assert_eq!(st.headers, [("Authorization".into(), "Bearer B".into())]);
        assert_eq!(st.cookies[0].value, "c9");
    }

    /// A page of the target also calls analytics and login providers with tokens of their own.
    #[test]
    fn a_learned_authorization_stays_with_its_site() {
        let reg = Registry::new();
        reg.upsert(Persona {
            key: "k".into(),
            ..Persona::default()
        });
        let learn = |at: &str, value: &str| {
            reg.learn_request("k", &url(at), &[("Authorization".into(), value.into())]);
        };
        let sent = |to: &str| {
            let mut headers = vec![("authorization".to_owned(), "Bearer SOMEONE-ELSE".to_owned())];
            assert!(reg.apply_headers("k", &url(to), &mut headers));
            headers.pop().map(|(_, v)| v)
        };
        learn("https://api.shop.example/me", "Bearer SHOP");
        learn("https://eu.metrics.test/track", "Basic METRICS");
        assert_eq!(
            sent("https://www.shop.example/").as_deref(),
            Some("Bearer SHOP")
        );
        assert_eq!(
            sent("https://metrics.test/").as_deref(),
            Some("Basic METRICS")
        );
        assert_eq!(
            sent("https://other.test/"),
            None,
            "another's token stayed on"
        );
        let raw =
            b"GET / HTTP/1.1\r\nHost: other.test\r\nAuthorization: Bearer SOMEONE-ELSE\r\n\r\n";
        let other = url("https://other.test/");
        let raw = reg.apply_raw_h1("k", &other, raw).expect("a head");
        assert_eq!(raw, b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");

        let state = reg.snapshot("k").expect("snapshot").0;
        assert!(state.is_known_at(&url("https://shop.example/")));
        assert!(!state.is_known_at(&url("https://other.test/")));
        assert_eq!(state.header_names().collect::<Vec<_>>(), ["Authorization"]);

        // What a login or the user sets is newer than what was learned, and goes everywhere.
        reg.update_state("k", |s| s.set_header("Authorization", "Bearer NEW"));
        assert_eq!(
            sent("https://www.shop.example/").as_deref(),
            Some("Bearer NEW")
        );
        learn("https://www.shop.example/", "Bearer NEWER");
        assert_eq!(
            sent("https://api.shop.example/").as_deref(),
            Some("Bearer NEWER")
        );
        assert_eq!(sent("https://other.test/").as_deref(), Some("Bearer NEW"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn refresh_is_singleflight() {
        let reg = Arc::new(Registry::new());
        reg.upsert(Persona {
            key: "k".into(),
            ..Persona::default()
        });
        let runs = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let reg = Arc::clone(&reg);
            let runs = Arc::clone(&runs);
            tasks.push(tokio::spawn(async move {
                reg.refresh("k", 0, |mut st| async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    st.headers.push(("Authorization".into(), "Bearer N".into()));
                    Ok(st)
                })
                .await
            }));
        }
        for t in tasks {
            assert_eq!(t.await.expect("join").expect("refresh"), 1);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(reg.snapshot("k").expect("snapshot").1, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_failed_refresh_answers_its_waiters() {
        let reg = Arc::new(Registry::new());
        reg.upsert(Persona {
            key: "k".into(),
            ..Persona::default()
        });
        let runs = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Barrier::new(50));
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let (reg, runs, started) = (Arc::clone(&reg), Arc::clone(&runs), Arc::clone(&started));
            tasks.push(tokio::spawn(async move {
                started.wait().await;
                reg.refresh("k", 0, |_| async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    Err::<PersonaState, _>("login down".to_owned())
                })
                .await
            }));
        }
        for t in tasks {
            let err = t.await.expect("join").expect_err("refresh fails");
            assert!(err.to_string().contains("login down"), "{err}");
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1, "one run for every waiter");
    }

    #[tokio::test]
    async fn traffic_learned_during_a_refresh_survives_it() {
        let reg = Arc::new(Registry::new());
        reg.upsert(Persona {
            key: "k".into(),
            ..Persona::default()
        });
        let u = url("https://app.test/");
        reg.learn_response("k", &u, &["old=1; Path=/"]);
        let reg2 = Arc::clone(&reg);
        reg.refresh("k", 0, |mut st| async move {
            // A proxied response lands while the macro runs.
            reg2.learn_response("k", &url("https://app.test/"), &["mid=1; Path=/"]);
            st.cookies.retain(|c| c.name != "old");
            st.headers.push(("Authorization".into(), "Bearer N".into()));
            Ok(st)
        })
        .await
        .expect("refresh");
        let st = reg.snapshot("k").expect("snapshot").0;
        let names: Vec<&str> = st.cookies.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            ["mid"],
            "the dropped cookie goes, the learned one stays"
        );
        assert_eq!(st.headers, [("Authorization".into(), "Bearer N".into())]);
    }

    #[test]
    fn rfc6265_domain_validation_in_place_learn_and_query_url_target() {
        let reg = Registry::new();
        reg.upsert(Persona {
            key: "k".into(),
            ..Persona::default()
        });
        let evil = url("https://evil.test/");
        // Cross-domain, TLD-wide, and IP-suffix cookies must be ignored.
        reg.learn_response(
            "k",
            &evil,
            &[
                "x=1; Domain=victim.test; Path=/",
                "tld=1; Domain=test; Path=/",
            ],
        );
        let ip_url = url("https://1.2.3.4/");
        reg.learn_response("k", &ip_url, &["ip=1; Domain=3.4; Path=/"]);
        assert!(reg.snapshot("k").unwrap().0.cookies.is_empty());

        // Subdomain cookie learned via Set-Cookie, then updated via learn_request in place without duplicating.
        let sub = url("https://api.app.test/v1/items");
        reg.learn_response("k", &sub, &["sid=v1; Domain=app.test; Path=/; Secure"]);
        reg.learn_request("k", &sub, &[("Cookie".into(), "=skip; sid=v2".into())]);
        let st = reg.snapshot("k").unwrap().0;
        assert_eq!(st.cookies.len(), 1);
        assert_eq!(st.cookies[0].value, "v2");
        assert_eq!(st.cookies[0].domain, "app.test");
        assert!(!st.cookies[0].host_only);
        assert!(st.cookies[0].secure);

        // An origin-form target with `://` in its query is still a path.
        let raw = b"GET /redirect?next=https://evil.test/ HTTP/1.1\r\nHost: api.app.test\r\n\r\n";
        let out = reg.apply_raw_h1("k", &sub, raw).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Cookie: sid=v2\r\n"), "{text}");
    }

    #[test]
    fn learn_request_matches_same_name_cookies_one_to_one() {
        let reg = Registry::new();
        let jar = |cookies: &[(&str, &str)]| {
            reg.upsert(Persona {
                key: "k".into(),
                ..Persona::default()
            });
            let u = url("https://app.test/");
            for (path, value) in cookies {
                reg.learn_response("k", &u, &[&format!("sid={value}; Path={path}")]);
            }
        };
        let values = || -> Vec<(String, String)> {
            let mut v: Vec<_> = reg
                .snapshot("k")
                .unwrap()
                .0
                .cookies
                .iter()
                .map(|c| (c.path.clone(), c.value.clone()))
                .collect();
            v.sort();
            v
        };
        let api = url("https://app.test/api/x");
        jar(&[("/api", "a"), ("/", "r")]);
        reg.learn_request(
            "k",
            &api,
            &[("Cookie".into(), "sid=api_new; sid=root_new".into())],
        );
        assert_eq!(
            values(),
            [
                ("/".to_owned(), "root_new".to_owned()),
                ("/api".to_owned(), "api_new".to_owned())
            ]
        );
        reg.learn_request(
            "k",
            &api,
            &[
                ("Cookie".into(), "sid=a2".into()),
                ("Cookie".into(), "sid=r2".into()),
            ],
        );
        assert_eq!(
            values(),
            [
                ("/".to_owned(), "r2".to_owned()),
                ("/api".to_owned(), "a2".to_owned())
            ]
        );

        let reg2 = Registry::new();
        reg2.upsert(Persona {
            key: "k".into(),
            ..Persona::default()
        });
        reg2.learn_request("k", &api, &[("Cookie".into(), "sid=x; sid=y".into())]);
        let st = reg2.snapshot("k").unwrap().0;
        assert_eq!(st.cookies.len(), 1);
        assert_eq!(st.cookies[0].value, "x");
    }

    #[test]
    fn read_value_set_cookie_replays_wire_order_and_deletions() {
        let u = url("https://app.test/login");
        let sc = |vals: &[&str]| -> Vec<(String, String)> {
            vals.iter()
                .map(|v| ("Set-Cookie".to_owned(), (*v).to_owned()))
                .collect()
        };
        let from = ExtractFrom::SetCookie {
            name: "sid".to_owned(),
        };

        // Last matching Set-Cookie wins on overwrite.
        assert_eq!(
            read_value(
                &from,
                &sc(&["sid=temp; Path=/", "sid=real; Path=/"]),
                b"",
                &u
            )
            .unwrap()
            .as_deref(),
            Some("real")
        );

        // Deletion clears a previously set cookie of the same (domain, path).
        assert_eq!(
            read_value(
                &from,
                &sc(&["sid=temp; Path=/", "sid=; Max-Age=0; Path=/"]),
                b"",
                &u
            )
            .unwrap(),
            None
        );

        // Re-setting after deletion returns the new cookie.
        assert_eq!(
            read_value(
                &from,
                &sc(&["sid=; Max-Age=0; Path=/", "sid=fresh; Path=/"]),
                b"",
                &u
            )
            .unwrap()
            .as_deref(),
            Some("fresh")
        );

        // An explicit extraction takes a Secure cookie an http:// login sets; only the jar
        // applies the secure-origin rules.
        assert_eq!(
            read_value(
                &from,
                &sc(&["sid=lab; Path=/; Secure"]),
                b"",
                &url("http://lab.test/login")
            )
            .unwrap()
            .as_deref(),
            Some("lab")
        );

        // Deleting one (domain, path) leaves another live scope intact.
        assert_eq!(
            read_value(
                &from,
                &sc(&[
                    "sid=root; Path=/",
                    "sid=api; Path=/api",
                    "sid=; Max-Age=0; Path=/api",
                ]),
                b"",
                &u
            )
            .unwrap()
            .as_deref(),
            Some("root")
        );

        // Overwriting an earlier scope moves it to the most-recent live position.
        assert_eq!(
            read_value(
                &from,
                &sc(&["sid=r1; Path=/", "sid=api; Path=/api", "sid=r2; Path=/"]),
                b"",
                &u
            )
            .unwrap()
            .as_deref(),
            Some("r2")
        );

        // Cross-domain cookies are ignored per RFC 6265.
        assert_eq!(
            read_value(
                &from,
                &sc(&["sid=good; Path=/", "sid=bad; Domain=other.test; Path=/"]),
                b"",
                &u
            )
            .unwrap()
            .as_deref(),
            Some("good")
        );
    }

    #[test]
    fn apply_raw_h1_strips_non_utf8_headers_and_handles_asterisk_and_multi_space() {
        let reg = Registry::new();
        reg.upsert(Persona {
            key: "k".into(),
            state: PersonaState {
                headers: vec![("Authorization".into(), "Bearer NEW".into())],
                cookies: vec![
                    SessionCookie {
                        value: "rootv".into(),
                        ..cookie("root", "app.test", true, "/", false)
                    },
                    SessionCookie {
                        value: "apiv".into(),
                        ..cookie("api", "app.test", true, "/api", false)
                    },
                ],
                ..PersonaState::default()
            },
            ..Persona::default()
        });

        // Non-UTF-8 Cookie and persona headers must be stripped, while unrelated non-UTF-8
        // headers stay untouched.
        let mut raw = b"GET /x HTTP/1.1\r\nHost: app.test\r\nCookie: old=".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe]);
        raw.extend_from_slice(b"\r\nAuthorization: Basic ");
        raw.push(0xff);
        raw.extend_from_slice(b"\r\nX-Raw: ");
        raw.push(0xff);
        raw.extend_from_slice(b"\r\n\r\n");

        let at = url("https://app.test/");
        let out = reg.apply_raw_h1("k", &at, &raw).expect("persona");
        assert!(
            !out.windows(b"old=".len()).any(|w| w == b"old="),
            "old non-UTF-8 Cookie must be stripped"
        );
        assert!(
            !out.windows(b"Basic".len()).any(|w| w == b"Basic"),
            "old non-UTF-8 Authorization must be stripped"
        );
        assert!(
            out.windows(b"X-Raw: \xff\r\n".len())
                .any(|w| w == b"X-Raw: \xff\r\n"),
            "unrelated non-UTF-8 header must stay byte-for-byte"
        );
        assert!(
            out.windows(b"Authorization: Bearer NEW\r\n".len())
                .any(|w| w == b"Authorization: Bearer NEW\r\n")
        );
        assert!(
            out.windows(b"Cookie: root=rootv\r\n".len())
                .any(|w| w == b"Cookie: root=rootv\r\n")
        );

        // OPTIONS * (with and without port) normalizes to `/` so root cookies apply and learn.
        for host in ["app.test", "app.test:8443"] {
            let opt = format!("OPTIONS * HTTP/1.1\r\nHost: {host}\r\nCookie: stale=1\r\n\r\n");
            let out = String::from_utf8(
                reg.apply_raw_h1("k", &url(&format!("https://{host}/")), opt.as_bytes())
                    .expect("persona"),
            )
            .expect("utf8");
            assert!(!out.contains("stale=1"), "{out}");
            assert!(out.contains("Cookie: root=rootv\r\n"), "{out}");
        }
        let opt = b"OPTIONS * HTTP/1.1\r\nHost: app.test:8443\r\n\r\n";
        reg.learn_raw_h1("k", &at, opt, &["learned=1"]);
        let st = reg.snapshot("k").expect("snapshot").0;
        assert!(
            st.cookies
                .iter()
                .any(|c| c.name == "learned" && c.domain == "app.test" && c.path == "/"),
            "{:?}",
            st.cookies
        );

        // Multi-space request line still extracts `/api/items` and sends `/api`-scoped cookie.
        let multi = b"GET   /api/items   HTTP/1.1\r\nHost: app.test\r\n\r\n";
        let out =
            String::from_utf8(reg.apply_raw_h1("k", &at, multi).expect("persona")).expect("utf8");
        assert!(out.contains("api=apiv"), "{out}");
        assert!(out.contains("root=rootv"), "{out}");

        // Query-only and authority-form/empty targets normalize cleanly without corrupting Host.
        for req in [
            &b"GET ?a=1 HTTP/1.1\r\nHost: app.test\r\n\r\n"[..],
            &b"CONNECT app.test:443 HTTP/1.1\r\nHost: app.test:443\r\n\r\n"[..],
        ] {
            let out =
                String::from_utf8(reg.apply_raw_h1("k", &at, req).expect("persona")).expect("utf8");
            assert!(out.contains("Cookie: root=rootv"), "{out}");
        }
    }

    #[test]
    fn browser_login_serde_and_validate() {
        let raw = serde_json::json!({
            "profile": "p1",
            "steps": [
                {"action": "goto", "url": "https://t.test/login"},
                {"action": "fill", "selector": "#u", "value": "{{acct:alice.username}}"},
                {"action": "check", "selector": "#keep"},
                {"action": "press", "key": "Enter"},
                {"action": "wait_url", "contains": "/home", "timeout_ms": 5000}
            ],
            "success_url": "/home",
            "storage": [{"origin": "https://t.test", "key": "auth", "pointer": "/token", "header": "Authorization", "template": "Bearer {}"}]
        });
        let login: BrowserLogin = serde_json::from_value(raw).unwrap();
        assert_eq!(
            login.steps[2],
            BrowserStep::Check {
                selector: "#keep".into(),
                checked: true
            }
        );
        assert_eq!(login.storage[0].area, "local");
        login.validate().unwrap();
        let back: BrowserLogin =
            serde_json::from_value(serde_json::to_value(&login).unwrap()).unwrap();
        assert_eq!(back, login);

        let mut bad = login.clone();
        bad.steps.remove(0);
        assert!(bad.validate().unwrap_err().contains("goto"));
        let mut bad = login.clone();
        bad.steps.push(BrowserStep::Sleep { ms: 120_001 });
        assert!(bad.validate().is_err());
        let mut bad = login.clone();
        bad.storage[0].template = "Bearer".into();
        assert!(bad.validate().is_err());
        let mut bad = login;
        bad.steps.push(BrowserStep::Press { key: "F5".into() });
        assert!(bad.validate().is_err());
    }

    #[test]
    fn browser_harvest_keeps_the_login_hosts_cookies() {
        assert!(domain_covers("t.test", "t.test"));
        assert!(domain_covers("t.test", "app.t.test"));
        assert!(!domain_covers("t.test", "evilt.test"));
        assert!(!domain_covers("app.t.test", "t.test"));
        let login = BrowserLogin {
            steps: vec![
                BrowserStep::Goto {
                    url: "https://App.T.test/login".into(),
                },
                BrowserStep::Goto {
                    url: "{{acct:alice.target}}".into(),
                },
            ],
            ..BrowserLogin::default()
        };
        let (domains, hosts) = login.cookie_hosts();
        assert!(domains.is_empty());
        assert_eq!(hosts, ["app.t.test"]);
        let raw = serde_json::json!([
            {"name": "sid", "value": "1", "domain": ".t.test", "path": "/", "secure": true, "expires": 1_900_000_000.5},
            {"name": "host", "value": "2", "domain": "app.t.test", "path": "/a", "expires": -1},
            {"name": "other", "value": "3", "domain": "other.test"},
            {"name": "sub", "value": "4", "domain": "x.app.t.test"}
        ]);
        let names = |c: &[SessionCookie]| c.iter().map(|c| c.name.clone()).collect::<Vec<_>>();
        let by_host = harvest_cookies(&raw, &domains, &hosts);
        assert_eq!(names(&by_host), ["sid", "host"]);
        assert_eq!(
            by_host[0],
            SessionCookie {
                name: "sid".into(),
                value: "1".into(),
                domain: "t.test".into(),
                host_only: false,
                path: "/".into(),
                secure: true,
                expires: Some(1_900_000_000)
            }
        );
        assert!(by_host[1].host_only && by_host[1].expires.is_none());
        let by_domain = harvest_cookies(&raw, &[" .APP.t.test".into()], &hosts);
        assert_eq!(names(&by_domain), ["host", "sub"]);
        assert!(harvest_cookies(&serde_json::json!({}), &domains, &hosts).is_empty());
    }

    #[test]
    fn storage_values_become_headers() {
        let s = StorageExtraction {
            key: "auth".into(),
            pointer: "/token".into(),
            header: "Authorization".into(),
            template: "Bearer {}".into(),
            ..StorageExtraction::default()
        };
        assert_eq!(
            s.header(r#"{"token":"abc"}"#),
            Some(("Authorization".into(), "Bearer abc".into()))
        );
        let n = StorageExtraction {
            pointer: "/n".into(),
            ..s.clone()
        };
        assert_eq!(
            n.header(r#"{"n":7}"#),
            Some(("Authorization".into(), "Bearer 7".into()))
        );
        assert_eq!(s.header("not json"), None);
        assert_eq!(s.header(r#"{"other":1}"#), None);
        let whole = StorageExtraction {
            pointer: String::new(),
            ..s
        };
        assert_eq!(
            whole.header("raw-token"),
            Some(("Authorization".into(), "Bearer raw-token".into()))
        );
    }

    #[test]
    fn tags_for_returns_sorted_bound_tags() {
        let reg = Registry::new();
        assert!(reg.tags_for("alice").is_empty());

        reg.bind_tag("profile-z", "alice");
        reg.bind_tag("profile-a", "alice");
        reg.bind_tag("profile-b", "bob");
        assert_eq!(reg.tags_for("alice"), vec!["profile-a", "profile-z"]);
        assert_eq!(reg.tags_for("bob"), vec!["profile-b"]);

        // Rebinding a tag moves it to the new persona.
        reg.bind_tag("profile-a", "bob");
        assert_eq!(reg.tags_for("alice"), vec!["profile-z"]);
        assert_eq!(reg.tags_for("bob"), vec!["profile-a", "profile-b"]);

        reg.unbind_key("bob");
        assert!(reg.tags_for("bob").is_empty());
        assert_eq!(reg.tags_for("alice"), vec!["profile-z"]);
    }
}

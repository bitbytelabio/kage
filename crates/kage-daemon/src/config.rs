//! Daemon settings (proxy listener, OAST server, fumi, browser engine…): `~/.kage/config.toml`
//! shared by every project, overridden per key by `<data>/kage.toml`. Environment variables
//! override both; secrets (tokens, API keys) live in the vault.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use kage_scan::policy::{PolicyConfig, STRENGTHS, THRESHOLDS};
use kage_script::CallError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct OastConfig {
    /// Interactsh server (host or http(s) URL); also `KAGE_OAST_SERVER` / `INTERACTSH_SERVER`.
    pub server: String,
    /// More payload domains of the same server (`-domain a,b,c`).
    pub domains: Vec<String>,
    /// Correlation id length of the server (`-cidl`); 0 = measure it with `oast.nonce_length`.
    pub id_length: usize,
    /// Nonce length of the server (`-cidn`); 0 = measure it with `oast.id_length`.
    pub nonce_length: usize,
    /// Allow public Interactsh servers: a public `oast.server` or domain, or, when
    /// `oast.server` is empty, the built-in pool oast.pro…oast.me (self-host preferred).
    pub allow_public: bool,
    /// Seconds between polls while probes are live (default 5).
    pub poll_secs: u64,
    /// Interactsh auth token for the self-hosted `oast.server`; global layer only
    /// (`~/.kage/config.toml`), never returned by `config.show`.
    pub token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct FumiConfig {
    /// Pull API base URL (default `https://fumi.bitbytelab.dev`); global layer only
    /// (`~/.kage/config.toml`), also `KAGE_FUMI_URL`.
    pub url: String,
    /// fumi Pull API token; global layer only (`~/.kage/config.toml`), never returned by
    /// `config.show`.
    pub token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct BrowserConfig {
    /// Engine provider (`shardx-cdn`).
    pub engine: String,
    /// Fetch Widevine at engine install time.
    pub widevine: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct CaptchaConfig {
    /// 2Captcha-compatible API base (default `https://api.2captcha.com`).
    pub api: String,
    /// Solves allowed per UTC day across the project (default 50; budget exit 7 beyond).
    pub cap: u32,
    /// 2Captcha API key; global layer only (`~/.kage/config.toml`), never returned by
    /// `config.show`.
    pub api_key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct PacerConfig {
    /// Agent sends per second per host (Repeater, jobs, authz, checks); unset = 10, 0 = unpaced.
    pub rps: Option<f64>,
}

/// A shared resource pool (`[pools.NAME]`): concurrency, start spacing and 429/503 back-off
/// shared by every job and send that uses it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct PoolConfig {
    /// Requests in flight at once.
    pub max_concurrent: u32,
    /// Spacing between request starts, plus up to `jitter_ms` at random.
    pub delay_ms: u64,
    pub jitter_ms: u64,
    /// Back off a host that answers a `backoff_on` status (Retry-After, else exponential).
    pub backoff: bool,
    pub backoff_on: Vec<u16>,
    /// Longest back-off and per-host spacing.
    pub max_backoff_secs: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_concurrent: 32,
            delay_ms: 0,
            jitter_ms: 0,
            backoff: true,
            backoff_on: vec![429, 503],
            max_backoff_secs: 60,
        }
    }
}

/// A client certificate presented to upstream hosts matching `host`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ClientCertConfig {
    /// Host rule (scope syntax).
    pub host: String,
    /// PEM certificate chain (relative paths are under the data directory).
    pub cert: String,
    /// PEM private key; empty when it is in `cert`.
    pub key: String,
    /// The key is on a PKCS#11 token (`cert` is then an optional PEM chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkcs11: Option<Pkcs11Config>,
}

/// A private key on a PKCS#11 token.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct Pkcs11Config {
    /// The PKCS#11 module (`.so` / `.dylib`).
    pub module: String,
    /// Token label; empty: the first token holding the key.
    pub token: String,
    /// Label of the private key (and of its certificate on the token).
    pub key: String,
    /// Empty, or a `{{secret:NAME}}` placeholder resolved through the vault.
    pub pin: String,
}

/// An upstream proxy for hosts matching `host`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct RouteConfig {
    pub host: String,
    /// Proxy URL or `direct`.
    pub proxy: String,
}

/// Capture-proxy network settings (`net.*`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct NetConfig {
    /// Verify upstream certificates (system roots plus `ca_certs`); off by default.
    pub verify_upstream: bool,
    /// Invisible proxying on the main port.
    pub invisible: bool,
    /// Extra trusted CA bundles (PEM paths).
    pub ca_certs: Vec<String>,
    pub client_certs: Vec<ClientCertConfig>,
    /// Hosts never MITMed.
    pub passthrough: Vec<String>,
    /// When not empty, the only hosts MITMed.
    pub intercept_only: Vec<String>,
    /// Per-host upstream proxies, first match wins.
    pub routes: Vec<RouteConfig>,
    /// The upstream proxy for every host without a route; empty: kaged's `--upstream`.
    pub upstream: String,
    /// Names DNS mode answers itself, first match wins.
    pub dns_overrides: Vec<DnsOverrideConfig>,
    /// DNS mode removes ECH keys from HTTPS/SVCB answers.
    pub dns_strip_ech: bool,
}

/// A name DNS mode answers with `ip` instead of asking upstream.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct DnsOverrideConfig {
    /// `host.example` or `*.example` (any subdomain).
    pub name: String,
    pub ip: String,
}

/// A listener started by `listen.add` (saved in `[[proxy.listeners]]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct ListenerConfig {
    /// reverse, tcp_reverse, quic_reverse, transparent, transparent_udp, dns, socks5 or
    /// wireguard.
    pub kind: String,
    /// `ip:port`.
    pub listen: String,
    /// Reverse kinds: where clients go. wireguard: the `host[:port]` devices dial (default: this
    /// computer's address).
    pub target: String,
    /// dns: the resolver asked (default: the system's).
    pub upstream: String,
    /// socks5: UDP ASSOCIATE.
    pub udp: bool,
    /// Binds a non-loopback address.
    pub public: bool,
}

/// Automatic project backups (`backup.*`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct BackupConfig {
    /// Minutes between backups; 0 turns them off.
    pub interval_min: u64,
    /// Backups kept; older ones are deleted.
    pub keep: u32,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            interval_min: 0,
            keep: 7,
        }
    }
}

/// Repeater (`[repeater]`): body caps of one replay, in MiB.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct RepeaterConfig {
    /// Largest request body a replay sends (default 64).
    pub max_request_mib: u64,
    /// Larger response bodies are cut and marked truncated (default 32).
    pub max_response_mib: u64,
}

/// Authorization probes (`authz.*`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct AuthzConfig {
    /// Extra credential header names, stripped from the unauthenticated probe.
    pub cred_headers: Vec<String>,
}

/// The [`kage_proxy::ReplayLimits`] the settings ask for (`c` has its defaults applied).
pub(crate) fn replay_limits(c: &Config) -> kage_proxy::ReplayLimits {
    let mib = |v: u64| usize::try_from(v).unwrap_or(usize::MAX >> 20) << 20;
    kage_proxy::ReplayLimits {
        body: mib(c.repeater.max_request_mib),
        response: mib(c.repeater.max_response_mib),
    }
}

/// Scan settings (`scan.*`): the scan policy (rules turned off, alert filters, active-scan
/// strength and the confidence any automated finding needs to be filed) and live passive
/// scanning.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ScanConfig {
    /// `disabled`, `filters`, `strength` and `threshold`, as keys of `[scan]` itself.
    #[serde(flatten)]
    pub policy: PolicyConfig,
    /// Live passive scanning of recorded traffic (default on); off queues new exchanges until
    /// it is turned on again.
    pub passive: Option<bool>,
    /// What live passive scanning reads: `all` (default) or `in` (in-scope traffic only).
    pub passive_scope: String,
}

/// Proxy listener (`[proxy]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ProxyConfig {
    /// Address (`ip:port`) bound at daemon start; empty: the persisted one, else 127.0.0.1:8080.
    pub listen: String,
    /// Record proxied traffic (default on); off still proxies it, storing nothing.
    pub capture: Option<bool>,
    /// Listeners `listen.add` saved; started with kaged.
    pub listeners: Vec<ListenerConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct Config {
    pub proxy: ProxyConfig,
    pub oast: OastConfig,
    pub fumi: FumiConfig,
    pub browser: BrowserConfig,
    pub captcha: CaptchaConfig,
    pub pacer: PacerConfig,
    pub net: NetConfig,
    pub scan: ScanConfig,
    pub backup: BackupConfig,
    pub repeater: RepeaterConfig,
    pub authz: AuthzConfig,
    /// Resource pools by name; `default` always exists.
    pub pools: std::collections::BTreeMap<String, PoolConfig>,
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

impl Config {
    /// With default values filled in, without environment overrides.
    pub(crate) fn with_defaults(&self) -> Self {
        let mut c = self.clone();
        c.apply_defaults();
        c
    }

    /// With environment overrides and defaults applied.
    pub(crate) fn effective(&self) -> Self {
        self.effective_with(env)
    }

    fn effective_with(&self, get_env: impl Fn(&str) -> Option<String>) -> Self {
        let mut c = self.clone();
        if let Some(v) = get_env("KAGE_OAST_SERVER").or_else(|| get_env("INTERACTSH_SERVER")) {
            c.oast.server = v;
        }
        if let Some(v) = get_env("KAGE_FUMI_URL") {
            c.fumi.url = v;
        }
        if let Some(v) = get_env("KAGE_CAPTCHA_API") {
            c.captcha.api = v;
        }
        c.apply_defaults();
        c
    }

    fn apply_defaults(&mut self) {
        if self.oast.poll_secs == 0 {
            self.oast.poll_secs = 5;
        }
        // A hand-edited kage.toml may hold any float: an invalid rate falls back to the default.
        if self
            .pacer
            .rps
            .is_some_and(|v| crate::pacer::check_rps(v).is_err())
        {
            self.pacer.rps = Some(10.0);
        }
        if self.fumi.url.is_empty() {
            self.fumi.url = "https://fumi.bitbytelab.dev".to_owned();
        }
        if self.browser.engine.is_empty() {
            self.browser.engine = "shardx-cdn".to_owned();
        }
        if self.captcha.cap == 0 {
            self.captcha.cap = 50;
        }
        if self.pacer.rps.is_none() {
            self.pacer.rps = Some(10.0);
        }
        if self.captcha.api.is_empty() {
            self.captcha.api = "https://api.2captcha.com".to_owned();
        }
        if self.scan.policy.strength.is_empty() {
            self.scan.policy.strength = "medium".to_owned();
        }
        if self.scan.policy.threshold.is_empty() {
            self.scan.policy.threshold = "tentative".to_owned();
        }
        self.scan.passive.get_or_insert(true);
        if self.scan.passive_scope.is_empty() {
            self.scan.passive_scope = "all".to_owned();
        }
        self.proxy.capture.get_or_insert(true);
        if self.repeater.max_request_mib == 0 {
            self.repeater.max_request_mib = 64;
        }
        if self.repeater.max_response_mib == 0 {
            self.repeater.max_response_mib = 32;
        }
        self.pools.entry("default".to_owned()).or_default();
    }
}

/// Which settings file an edit goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layer {
    /// `~/.kage/config.toml`, read by every project's daemon.
    Global,
    /// `<data>/kage.toml`, overriding the global layer per key.
    Project,
}

impl Layer {
    /// `None` or "project": the project layer; "global": the global one.
    pub(crate) fn parse(s: Option<&str>) -> Result<Layer, CallError> {
        match s.map(str::trim) {
            None | Some("" | "project") => Ok(Layer::Project),
            Some("global") => Ok(Layer::Global),
            Some(_) => Err(CallError::usage("layer must be global or project")),
        }
    }
}

/// One edit of one key.
pub(crate) enum Edit {
    /// A scalar key's text value.
    Set(String),
    /// A list key's JSON value (an array, or for `pools` an object of name → settings).
    Json(serde_json::Value),
    /// Removes the key from the layer.
    Unset,
}

/// The two files as written, and their merge.
struct Layers {
    global: toml::Table,
    project: toml::Table,
    merged: Config,
}

/// `<data>/kage.toml` over `~/.kage/config.toml`: a project key replaces the global one
/// (lists whole; `[pools]` merge by name). Each file holds only the keys set in its layer.
pub(crate) struct ConfigFile {
    project_path: PathBuf,
    global_path: Option<PathBuf>,
    /// The file that could not be used at start when the files may name a WireGuard tunnel: which
    /// traffic belongs in it is then unknown ([`Self::check_complete`]).
    lost: Option<PathBuf>,
    state: Mutex<Layers>,
}

/// Settable keys with a text value: `section.key`.
pub(crate) const KEYS: &[&str] = &[
    "proxy.listen",
    "oast.server",
    "oast.id_length",
    "oast.nonce_length",
    "oast.allow_public",
    "oast.poll_secs",
    "oast.token",
    "fumi.url",
    "fumi.token",
    "browser.engine",
    "browser.widevine",
    "captcha.api",
    "captcha.api_key",
    "captcha.cap",
    "pacer.rps",
    "net.verify_upstream",
    "net.invisible",
    "net.upstream",
    "net.dns_strip_ech",
    "backup.interval_min",
    "backup.keep",
    "scan.strength",
    "scan.threshold",
    "scan.passive",
    "scan.passive_scope",
    "proxy.capture",
    "repeater.max_request_mib",
    "repeater.max_response_mib",
];

/// Settable keys with a JSON value.
pub(crate) const LIST_KEYS: &[&str] = &[
    "oast.domains",
    "net.ca_certs",
    "net.client_certs",
    "net.passthrough",
    "net.intercept_only",
    "net.routes",
    "net.dns_overrides",
    "scan.disabled",
    "scan.filters",
    "authz.cred_headers",
    "pools",
];

/// Keys that apply when kaged restarts.
pub(crate) const RESTART_KEYS: &[&str] = &["proxy.listen"];

/// Keys kept only in the global file and hidden from `config.show` (shown as [`REDACTED`]).
pub(crate) const SECRET_KEYS: &[&str] = &["oast.token", "fumi.token", "captcha.api_key"];
/// Keys kept only in the global file (the secret keys, and operator infrastructure the
/// settings pages do not show): a project file never supplies them.
pub(crate) const GLOBAL_KEYS: &[&str] =
    &["oast.token", "fumi.token", "captcha.api_key", "fumi.url"];
/// What `config.show` returns for a set secret key.
pub(crate) const REDACTED: &str = "********";

/// The file's table (empty when there is no file); `None`, with a warning, when it cannot be
/// read or parsed.
fn read_table(path: &Path) -> Option<toml::Table> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(toml::Table::new()),
        Err(e) => {
            tracing::warn!("kage.toml {}: {e}; ignored", path.display());
            return None;
        }
    };
    raw.parse()
        .map_err(|e| tracing::warn!("kage.toml {}: {e}; ignored", path.display()))
        .ok()
}

/// `top` over `base`: tables merge, every other value (lists too) replaces.
fn overlay(base: &mut toml::Table, top: &toml::Table) {
    for (k, v) in top {
        match (base.get_mut(k), v) {
            (Some(toml::Value::Table(b)), toml::Value::Table(t)) => overlay(b, t),
            _ => {
                base.insert(k.clone(), v.clone());
            }
        }
    }
}

fn to_config(t: &toml::Table) -> Result<Config, String> {
    toml::Value::Table(t.clone())
        .try_into()
        .map_err(|e: toml::de::Error| e.to_string())
}

fn merged(global: &toml::Table, project: &toml::Table) -> Result<Config, String> {
    let mut t = global.clone();
    // A hand-edited project file never supplies a global-only key.
    let mut p = project.clone();
    for k in GLOBAL_KEYS {
        remove_path(&mut p, k);
    }
    overlay(&mut t, &p);
    to_config(&t)
}

fn to_table(c: &Config) -> Result<toml::Table, CallError> {
    toml::Table::try_from(c).map_err(|e| CallError::usage(format!("invalid config value: {e}")))
}

/// Writes into `dst` the keys whose value differs from `before` to `after`, and removes the
/// keys `after` dropped; sub-tables left empty go too.
fn write_diff(dst: &mut toml::Table, before: &toml::Table, after: &toml::Table) {
    for (k, a) in after {
        match (before.get(k), a) {
            (Some(toml::Value::Table(b)), toml::Value::Table(a)) => {
                if !matches!(dst.get(k), Some(toml::Value::Table(_))) {
                    dst.insert(k.clone(), toml::Value::Table(toml::Table::new()));
                }
                if let Some(toml::Value::Table(d)) = dst.get_mut(k) {
                    write_diff(d, b, a);
                }
            }
            (Some(b), a) if b == a => {}
            _ => {
                dst.insert(k.clone(), a.clone());
            }
        }
    }
    for k in before.keys() {
        if !after.contains_key(k) {
            dst.remove(k);
        }
    }
    dst.retain(|_, v| !matches!(v, toml::Value::Table(t) if t.is_empty()));
}

/// Removes the dotted `key`, pruning parents left empty.
fn remove_path(t: &mut toml::Table, key: &str) {
    match key.split_once('.') {
        None => {
            t.remove(key);
        }
        Some((head, rest)) => {
            if let Some(toml::Value::Table(sub)) = t.get_mut(head) {
                remove_path(sub, rest);
                if sub.is_empty() {
                    t.remove(head);
                }
            }
        }
    }
}

/// Sets a list key from JSON (a JSON string is parsed first: the CLI passes text).
fn set_json(
    c: &mut Config,
    inherited_pools: &PoolMap,
    key: &str,
    v: &serde_json::Value,
) -> Result<(), CallError> {
    let parsed;
    let v = match v {
        serde_json::Value::String(s) => {
            parsed = serde_json::from_str(s)
                .map_err(|_| CallError::usage(format!("value must be JSON for {key}")))?;
            &parsed
        }
        v => v,
    };
    fn from<T: serde::de::DeserializeOwned>(
        key: &str,
        v: &serde_json::Value,
    ) -> Result<T, CallError> {
        serde_json::from_value(v.clone()).map_err(|e| CallError::usage(format!("{key}: {e}")))
    }
    match key {
        "net.ca_certs" => c.net.ca_certs = from(key, v)?,
        "net.client_certs" => c.net.client_certs = from(key, v)?,
        "net.passthrough" => c.net.passthrough = from(key, v)?,
        "net.intercept_only" => c.net.intercept_only = from(key, v)?,
        "net.routes" => c.net.routes = from(key, v)?,
        "net.dns_overrides" => c.net.dns_overrides = dns_overrides(v)?,
        "oast.domains" => c.oast.domains = domains(v)?,
        "scan.disabled" => c.scan.policy.disabled = from(key, v)?,
        "scan.filters" => c.scan.policy.filters = from(key, v)?,
        "authz.cred_headers" => c.authz.cred_headers = cred_headers(v)?,
        "pools" => {
            let pools: PoolMap = from(key, v)?;
            crate::fns::pool::check_pools(&pools)?;
            // The layer's pools: what it inherits stays, by name, unless given here. A pool
            // equal to what the layer inherits (the shown `default` too) is not written.
            let mut next = inherited_pools.clone();
            for (name, pool) in pools {
                let inherited = inherited_pools
                    .get(&name)
                    .cloned()
                    .or_else(|| (name == "default").then(PoolConfig::default));
                if inherited.as_ref() != Some(&pool) {
                    next.insert(name, pool);
                }
            }
            c.pools = next;
        }
        _ => unreachable!("LIST_KEYS"),
    }
    Ok(())
}

type PoolMap = std::collections::BTreeMap<String, PoolConfig>;

/// `authz.cred_headers`: a list of header names (RFC 9110 tokens).
fn cred_headers(v: &serde_json::Value) -> Result<Vec<String>, CallError> {
    let items = v
        .as_array()
        .ok_or_else(|| CallError::usage("authz.cred_headers must be a list"))?;
    items
        .iter()
        .map(|it| {
            let s = it.as_str().ok_or_else(|| {
                CallError::usage(format!("authz.cred_headers entry {it} is not a string"))
            })?;
            let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
            if s.is_empty() || !s.bytes().all(tchar) {
                return Err(CallError::usage(format!(
                    "authz.cred_headers entry {s:?} is not a header name"
                )));
            }
            Ok(s.to_owned())
        })
        .collect()
}

/// `net.dns_overrides` entries: `{name, ip}` maps or `"NAME => IP"` text.
fn dns_overrides(v: &serde_json::Value) -> Result<Vec<DnsOverrideConfig>, CallError> {
    let items = v
        .as_array()
        .ok_or_else(|| CallError::usage("net.dns_overrides must be a list"))?;
    items
        .iter()
        .map(|it| {
            let o = match it {
                serde_json::Value::String(s) => {
                    let (name, ip) = s.split_once("=>").ok_or_else(|| {
                        CallError::usage(format!(
                            "net.dns_overrides entry {s:?} must be NAME => IP"
                        ))
                    })?;
                    DnsOverrideConfig {
                        name: name.trim().to_owned(),
                        ip: ip.trim().to_owned(),
                    }
                }
                v => serde_json::from_value(v.clone())
                    .map_err(|e| CallError::usage(format!("net.dns_overrides: {e}")))?,
            };
            let name = o.name.trim_end_matches('.');
            let bare = name.strip_prefix("*.").unwrap_or(name);
            if bare.is_empty() || bare.contains(['*', ' ', '/']) {
                return Err(CallError::usage(format!(
                    "dns override name {:?} must be host.example or *.example",
                    o.name
                )));
            }
            if o.ip.parse::<std::net::IpAddr>().is_err() {
                return Err(CallError::usage(format!(
                    "dns override {}: {:?} is not an IP",
                    o.name, o.ip
                )));
            }
            Ok(o)
        })
        .collect()
}

/// `oast.domains`: bare host names of the server's other payload domains.
fn domains(v: &serde_json::Value) -> Result<Vec<String>, CallError> {
    let items = v
        .as_array()
        .ok_or_else(|| CallError::usage("oast.domains must be a list of domain names"))?;
    let mut out = Vec::new();
    for it in items {
        let raw = it
            .as_str()
            .ok_or_else(|| CallError::usage("oast.domains entries must be strings"))?
            .trim();
        let d = raw.trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty()
            || d.contains(['/', ':', ' ', '*', '@'])
            || d.starts_with('.')
            || d.contains("..")
        {
            return Err(CallError::usage(format!(
                "oast.domains entry {raw:?} is not a host name: write bare domains like oast-a.example.com"
            )));
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    Ok(out)
}

fn unknown_key(key: &str) -> CallError {
    CallError::usage(format!("unknown config key {key:?}")).with_hint(format!(
        "keys: {}, {}",
        KEYS.join(", "),
        LIST_KEYS.join(", ")
    ))
}

impl ConfigFile {
    pub(crate) fn load(project_path: PathBuf, global_path: Option<PathBuf>) -> Self {
        let global = global_path
            .as_deref()
            .map_or_else(|| Some(toml::Table::new()), read_table);
        let project = read_table(&project_path);
        let mut global_ok = global.is_some();
        let mut project_ok = project.is_some();
        let (global, project) = (global.unwrap_or_default(), project.unwrap_or_default());
        let merged = merged(&global, &project).unwrap_or_else(|e| {
            tracing::warn!("kage.toml: {e}; using the defaults");
            global_ok &= to_config(&global).is_ok();
            project_ok &= !global_ok;
            Config::default()
        });
        let mut file = Self {
            project_path,
            global_path,
            lost: None,
            state: Mutex::new(Layers {
                global,
                project,
                merged,
            }),
        };
        if !(global_ok && project_ok) && file.may_name_tunnel() {
            let bad = file.global_path.as_ref().filter(|_| !global_ok);
            file.lost = Some(bad.unwrap_or(&file.project_path).clone());
        }
        file
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Layers> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The lock, with the global file read again: every project's daemon writes it, so an edit
    /// planned from this daemon's startup copy would drop theirs.
    fn lock_fresh(&self) -> std::sync::MutexGuard<'_, Layers> {
        let mut l = self.lock();
        if let Some(path) = &self.global_path
            && let Some(global) = read_table(path)
            && global != l.global
        {
            match merged(&global, &l.project) {
                Ok(m) => {
                    l.global = global;
                    l.merged = m;
                }
                Err(e) => tracing::warn!("kage.toml {}: {e}; ignored", path.display()),
            }
        }
        l
    }

    /// The settings with environment overrides.
    pub(crate) fn get(&self) -> Config {
        self.lock().merged.effective()
    }

    /// Global ⊕ project file settings, without environment or defaults.
    pub(crate) fn raw(&self) -> Config {
        self.lock_fresh().merged.clone()
    }

    /// What a project without its own value sees from the global layer (defaults applied,
    /// without environment overrides).
    pub(crate) fn inherited(&self) -> Config {
        to_config(&self.lock_fresh().global)
            .unwrap_or_default()
            .with_defaults()
    }

    /// (global, project) files as written.
    pub(crate) fn tables(&self) -> (toml::Table, toml::Table) {
        let l = self.lock_fresh();
        (l.global.clone(), l.project.clone())
    }

    pub(crate) fn paths(&self) -> (Option<&Path>, &Path) {
        (self.global_path.as_deref(), &self.project_path)
    }

    /// Fails when a file could not be used at start and the files may name a WireGuard tunnel:
    /// the settings known here may send its traffic out directly, and saving them would overwrite
    /// the file. Only a restart of kaged reads the file again.
    pub(crate) fn check_complete(&self) -> Result<(), CallError> {
        let Some(path) = &self.lost else {
            return Ok(());
        };
        Err(CallError::usage(format!(
            "{} could not be read when kaged started, and the settings may name a WireGuard tunnel",
            path.display()
        ))
        .with_hint(
            "all traffic fails and no setting can be changed until you fix the file and restart kaged",
        ))
    }

    /// Whether a settings file, valid or not, names a `wireguard:` URL, or exists but cannot be
    /// read and so might.
    pub(crate) fn may_name_tunnel(&self) -> bool {
        self.global_path
            .iter()
            .chain([&self.project_path])
            .any(|p| match std::fs::read(p) {
                Ok(raw) => String::from_utf8_lossy(&raw)
                    .to_ascii_lowercase()
                    .contains("wireguard:"),
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            })
    }

    /// The layer's new table and the new merge, after `edit`.
    fn plan(
        &self,
        l: &Layers,
        layer: Layer,
        key: &str,
        edit: &Edit,
    ) -> Result<(toml::Table, Config), CallError> {
        self.check_complete()?;
        let known = match edit {
            Edit::Set(_) => KEYS.contains(&key),
            Edit::Json(_) => LIST_KEYS.contains(&key),
            Edit::Unset => {
                KEYS.contains(&key)
                    || LIST_KEYS.contains(&key)
                    || key
                        .strip_prefix("pools.")
                        .is_some_and(crate::fns::pool::valid_name)
            }
        };
        if !known {
            return Err(unknown_key(key));
        }
        if layer == Layer::Project && GLOBAL_KEYS.contains(&key) {
            return Err(CallError::usage(format!(
                "{key} is global only: set it with layer=global (~/.kage/config.toml)"
            )));
        }
        let usage = |e: String| CallError::usage(e);
        let global = to_config(&l.global).map_err(usage)?;
        let (base, own) = match layer {
            Layer::Global => (global.clone(), &l.global),
            Layer::Project => (l.merged.clone(), &l.project),
        };
        let mut table = own.clone();
        let next = match edit {
            Edit::Unset => {
                remove_path(&mut table, key);
                None
            }
            Edit::Set(v) => {
                let mut next = base.clone();
                Self::apply_key(&mut next, key, v)?;
                Some(next)
            }
            Edit::Json(v) => {
                let mut next = base.clone();
                let inherited = match layer {
                    Layer::Global => PoolMap::new(),
                    Layer::Project => global.pools.clone(),
                };
                set_json(&mut next, &inherited, key, v)?;
                Some(next)
            }
        };
        if let Some(next) = &next {
            write_diff(&mut table, &to_table(&base)?, &to_table(next)?);
        }
        let new_merged = match layer {
            Layer::Global => merged(&table, &l.project),
            Layer::Project => merged(&l.global, &table),
        }
        .map_err(usage)?;
        if layer == Layer::Project
            && let Some(next) = next
            && new_merged != next
        {
            return Err(CallError::usage(format!(
                "{key} is set in the global settings; change it with layer=global"
            )));
        }
        Ok((table, new_merged))
    }

    /// The merge `edit` would give, without saving it.
    pub(crate) fn preview(
        &self,
        layer: Layer,
        key: &str,
        edit: &Edit,
    ) -> Result<Config, CallError> {
        let l = self.lock_fresh();
        self.plan(&l, layer, key, edit).map(|(_, merged)| merged)
    }

    /// Applies `edit` to the layer's file; returns the new merge.
    pub(crate) fn commit(&self, layer: Layer, key: &str, edit: &Edit) -> Result<Config, CallError> {
        let _global_lock = if layer == Layer::Global {
            let path = self.global_path.as_deref().ok_or_else(|| {
                CallError::runtime("no per-user config directory (set HOME or KAGE_CONFIG_DIR)")
            })?;
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                kage_rpc::paths::create_dir_0700(dir)
                    .map_err(|e| CallError::runtime(format!("create {}: {e}", dir.display())))?;
            }
            let lock_path = path.with_file_name("config.lock");
            let f = kage_rpc::paths::open_lock(&lock_path)
                .map_err(|e| CallError::runtime(format!("open {}: {e}", lock_path.display())))?;
            f.lock()
                .map_err(|e| CallError::runtime(format!("lock {}: {e}", lock_path.display())))?;
            Some(f)
        } else {
            None
        };
        let mut l = self.lock_fresh();
        let (table, merged) = self.plan(&l, layer, key, edit)?;
        match layer {
            Layer::Global => {
                let path = self.global_path.as_deref().ok_or_else(|| {
                    CallError::runtime("no per-user config directory (set HOME or KAGE_CONFIG_DIR)")
                })?;
                Self::write(path, &table)?;
                l.global = table;
            }
            Layer::Project => {
                Self::write(&self.project_path, &table)?;
                l.project = table;
            }
        }
        l.merged = merged.clone();
        Ok(merged)
    }

    pub(crate) fn apply_key(c: &mut Config, key: &str, value: &str) -> Result<(), CallError> {
        let b = |v: &str| match v {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" | "" => Ok(false),
            _ => Err(CallError::usage(format!("{key} must be true or false"))),
        };
        match key {
            "proxy.listen" => {
                let v = value.trim();
                if !v.is_empty() && v.parse::<std::net::SocketAddr>().is_err() {
                    return Err(CallError::usage(
                        "proxy.listen must be ip:port, e.g. 127.0.0.1:8080",
                    ));
                }
                c.proxy.listen = v.to_owned();
            }
            "oast.server" => c.oast.server = value.to_owned(),
            "oast.id_length" | "oast.nonce_length" => {
                let v: usize = value.trim().parse().map_err(|_| {
                    CallError::usage(format!(
                        "{key} must be a whole number from 0 to 60 (0 = measure the server)"
                    ))
                })?;
                if v != 0 && !(3..=60).contains(&v) {
                    return Err(CallError::usage(format!(
                        "{key} must be 0 (measure the server) or from 3 to 60"
                    )));
                }
                if key == "oast.id_length" {
                    c.oast.id_length = v;
                } else {
                    c.oast.nonce_length = v;
                }
                let (id, nonce) = (c.oast.id_length, c.oast.nonce_length);
                if id > 0 && nonce > 0 && id + nonce > 63 {
                    return Err(CallError::usage(format!(
                        "oast.id_length and oast.nonce_length together must be at most 63, got {id}+{nonce}"
                    )));
                }
            }
            "oast.allow_public" => c.oast.allow_public = b(value)?,
            "oast.poll_secs" => {
                let v: u64 = value
                    .parse()
                    .map_err(|_| CallError::usage("poll_secs must be an integer"))?;
                if v > i64::MAX as u64 {
                    return Err(CallError::usage(format!(
                        "oast.poll_secs must be ≤ {}",
                        i64::MAX
                    )));
                }
                c.oast.poll_secs = v;
            }
            "oast.token" | "fumi.token" | "captcha.api_key" => {
                let v = value.trim();
                if v == REDACTED {
                    return Err(CallError::usage(format!(
                        "{key}: send the token itself, not the redacted placeholder"
                    )));
                }
                let slot = match key {
                    "oast.token" => &mut c.oast.token,
                    "fumi.token" => &mut c.fumi.token,
                    _ => &mut c.captcha.api_key,
                };
                *slot = v.to_owned();
            }
            "fumi.url" => value.trim().clone_into(&mut c.fumi.url),
            "browser.engine" => c.browser.engine = value.to_owned(),
            "browser.widevine" => c.browser.widevine = b(value)?,
            "captcha.api" => c.captcha.api = value.to_owned(),
            "captcha.cap" => {
                c.captcha.cap = value
                    .parse()
                    .map_err(|_| CallError::usage("captcha.cap must be an integer"))?
            }
            "net.verify_upstream" => c.net.verify_upstream = b(value)?,
            "net.invisible" => c.net.invisible = b(value)?,
            "net.upstream" => value.trim().clone_into(&mut c.net.upstream),
            "net.dns_strip_ech" => c.net.dns_strip_ech = b(value)?,
            "repeater.max_request_mib" | "repeater.max_response_mib" => {
                let v = value
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|v| (1..=512).contains(v))
                    .ok_or_else(|| {
                        CallError::usage(format!("{key} must be an integer from 1 to 512 (MiB)"))
                    })?;
                if key == "repeater.max_request_mib" {
                    c.repeater.max_request_mib = v;
                } else {
                    c.repeater.max_response_mib = v;
                }
            }
            "backup.interval_min" => {
                let v: u64 = value.trim().parse().map_err(|_| {
                    CallError::usage("backup.interval_min must be an integer (0 = off)")
                })?;
                if v > i64::MAX as u64 {
                    return Err(CallError::usage(format!(
                        "backup.interval_min must be ≤ {}",
                        i64::MAX
                    )));
                }
                c.backup.interval_min = v;
            }
            "backup.keep" => {
                c.backup.keep = value
                    .trim()
                    .parse()
                    .ok()
                    .filter(|k| *k >= 1)
                    .ok_or_else(|| CallError::usage("backup.keep must be an integer ≥ 1"))?;
            }
            "scan.strength" => {
                if !STRENGTHS.contains(&value) {
                    return Err(CallError::usage(
                        "scan.strength must be low, medium or high",
                    ));
                }
                c.scan.policy.strength = value.to_owned();
            }
            "scan.threshold" => {
                if !THRESHOLDS.contains(&value) {
                    return Err(CallError::usage(
                        "scan.threshold must be tentative, firm or certain",
                    ));
                }
                c.scan.policy.threshold = value.to_owned();
            }
            "scan.passive" => c.scan.passive = Some(b(value)?),
            "scan.passive_scope" => {
                if !matches!(value, "all" | "in") {
                    return Err(CallError::usage("scan.passive_scope must be all or in"));
                }
                c.scan.passive_scope = value.to_owned();
            }
            "proxy.capture" => c.proxy.capture = Some(b(value)?),
            "pacer.rps" => {
                let v: f64 = value
                    .parse()
                    .map_err(|_| CallError::usage("pacer.rps must be a number (0 = unpaced)"))?;
                c.pacer.rps = Some(crate::pacer::check_rps(v)?);
            }
            _ => return Err(unknown_key(key)),
        }
        Ok(())
    }

    /// Sets a text key in the project layer.
    #[cfg(test)]
    pub(crate) fn set(&self, key: &str, value: &str) -> Result<(), CallError> {
        self.commit(Layer::Project, key, &Edit::Set(value.into()))
            .map(drop)
    }

    /// Edits the project's view of the settings with `f` and saves what changed to the project
    /// file; nothing changes when `f` fails.
    pub(crate) fn update(
        &self,
        f: impl FnOnce(&mut Config) -> Result<(), CallError>,
    ) -> Result<Config, CallError> {
        self.check_complete()?;
        let mut l = self.lock_fresh();
        let base = l.merged.clone();
        let mut next = base.clone();
        f(&mut next)?;
        let mut table = l.project.clone();
        write_diff(&mut table, &to_table(&base)?, &to_table(&next)?);
        let new_merged = merged(&l.global, &table).map_err(CallError::usage)?;
        if new_merged != next {
            return Err(CallError::usage(
                "that value is set in the global settings; change it with layer=global",
            ));
        }
        Self::write(&self.project_path, &table)?;
        l.project = table;
        l.merged = new_merged.clone();
        Ok(new_merged)
    }

    /// The keys an environment variable overrides now.
    pub(crate) fn env_keys() -> Vec<&'static str> {
        [
            (
                "oast.server",
                env("KAGE_OAST_SERVER").or_else(|| env("INTERACTSH_SERVER")),
            ),
            ("fumi.url", env("KAGE_FUMI_URL")),
            ("captcha.api", env("KAGE_CAPTCHA_API")),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.map(|_| k))
        .collect()
    }

    fn write(path: &Path, t: &toml::Table) -> Result<(), CallError> {
        let raw = toml::to_string_pretty(t).map_err(|e| CallError::runtime(e.to_string()))?;
        kage_rpc::paths::write_atomic_0600(path, raw.as_bytes())
            .map_err(|e| CallError::runtime(format!("write kage.toml: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Dirs(PathBuf);

    impl Dirs {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kage-config-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn load(&self, global: &str, project: &str) -> ConfigFile {
            std::fs::write(self.global(), global).unwrap();
            std::fs::write(self.project(), project).unwrap();
            ConfigFile::load(self.project(), Some(self.global()))
        }

        fn global(&self) -> PathBuf {
            self.0.join("global.toml")
        }

        fn project(&self) -> PathBuf {
            self.0.join("project.toml")
        }

        fn table(path: PathBuf) -> toml::Table {
            std::fs::read_to_string(path).unwrap().parse().unwrap()
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn project_overrides_global_per_key() {
        let d = Dirs::new("override");
        let c = d.load(
            "[oast]\npoll_secs = 9\nserver = \"g.example\"\n[net]\npassthrough = [\"a.com\"]",
            "[oast]\nserver = \"p.example\"",
        );
        let g = c.get();
        assert_eq!(g.oast.poll_secs, 9);
        assert_eq!(g.oast.server, "p.example");
        assert_eq!(g.net.passthrough, ["a.com"]);
        assert_eq!(c.inherited().oast.server, "g.example");
    }

    #[test]
    fn secret_keys_global_only() {
        fn value(c: &ConfigFile, key: &str) -> String {
            let v = serde_json::to_value(c.get()).unwrap();
            let (table, field) = key.split_once('.').unwrap();
            v[table][field].as_str().unwrap().to_owned()
        }
        for key in SECRET_KEYS {
            let (table, field) = key.split_once('.').unwrap();
            let d = Dirs::new(&format!("secret-{table}"));
            let c = d.load("", &format!("[{table}]\n{field} = \"proj\"\n"));
            assert_eq!(
                value(&c, key),
                "",
                "{key}: a project file never supplies it"
            );
            c.commit(Layer::Global, key, &Edit::Set(" t1 ".into()))
                .unwrap();
            assert_eq!(Dirs::table(d.global())[table][field].as_str(), Some("t1"));
            assert_eq!(value(&c, key), "t1");
            for edit in [Edit::Set("x".into()), Edit::Unset] {
                let err = c.commit(Layer::Project, key, &edit).unwrap_err();
                assert_eq!(err.code, "usage", "{key}: {err}");
            }
            let err = c
                .commit(Layer::Global, key, &Edit::Set(REDACTED.into()))
                .unwrap_err();
            assert_eq!(err.code, "usage", "{key}: {err}");
            assert_eq!(value(&c, key), "t1");
        }
    }

    #[test]
    fn fumi_url_is_global_only_and_defaults() {
        let d = Dirs::new("fumi-url");
        let c = d.load("", "[fumi]\nurl = \"https://proj.example\"\n");
        assert_eq!(c.get().fumi.url, "https://fumi.bitbytelab.dev");
        let err = c
            .commit(
                Layer::Project,
                "fumi.url",
                &Edit::Set("https://p.example".into()),
            )
            .unwrap_err();
        assert_eq!(err.code, "usage", "{err}");
        c.commit(
            Layer::Global,
            "fumi.url",
            &Edit::Set(" https://g.example ".into()),
        )
        .unwrap();
        assert_eq!(c.get().fumi.url, "https://g.example");
        assert_eq!(
            Dirs::table(d.global())["fumi"]["url"].as_str(),
            Some("https://g.example")
        );
    }

    #[test]
    fn writes_are_sparse() {
        let d = Dirs::new("sparse");
        let c = d.load("", "");
        c.set("oast.poll_secs", "7").unwrap();
        let want: toml::Table = "[oast]\npoll_secs = 7".parse().unwrap();
        assert_eq!(Dirs::table(d.project()), want);
    }

    #[test]
    fn global_layer_and_unset() {
        let d = Dirs::new("layers");
        let c = d.load("", "");
        let set = |v: &str| Edit::Set(v.into());
        c.commit(Layer::Global, "scan.strength", &set("high"))
            .unwrap();
        assert_eq!(c.get().scan.policy.strength, "high");
        let want: toml::Table = "[scan]\nstrength = \"high\"".parse().unwrap();
        assert_eq!(Dirs::table(d.global()), want);
        c.commit(Layer::Project, "scan.strength", &set("low"))
            .unwrap();
        assert_eq!(c.get().scan.policy.strength, "low");
        c.commit(Layer::Project, "scan.strength", &Edit::Unset)
            .unwrap();
        assert_eq!(c.get().scan.policy.strength, "high");
        assert!(
            Dirs::table(d.project()).is_empty(),
            "unset leaves no empty [scan]"
        );
    }

    #[test]
    fn list_keys_replace_and_pools_merge() {
        let d = Dirs::new("lists");
        let c = d.load("[pools.slow]\nmax_concurrent = 2", "");
        c.commit(
            Layer::Project,
            "net.passthrough",
            &Edit::Json(json!(["b.com"])),
        )
        .unwrap();
        assert_eq!(c.get().net.passthrough, ["b.com"]);
        c.commit(
            Layer::Project,
            "pools",
            &Edit::Json(json!({"default": {}, "fast": {"max_concurrent": 64}})),
        )
        .unwrap();
        let project = Dirs::table(d.project());
        assert!(
            !project["pools"].as_table().unwrap().contains_key("default"),
            "the default pool at its defaults is not written: {project}"
        );
        let pools = c.get().pools;
        assert!(
            ["slow", "fast", "default"]
                .iter()
                .all(|p| pools.contains_key(*p)),
            "{pools:?}"
        );
        assert_eq!(pools["fast"].max_concurrent, 64);
        let err = c
            .update(|c| {
                c.pools.remove("slow");
                Ok(())
            })
            .unwrap_err();
        assert!(err.to_string().contains("global settings"), "{err}");
        // A CLI value arrives as text.
        c.commit(
            Layer::Project,
            "scan.disabled",
            &Edit::Json(json!("[\"x\"]")),
        )
        .unwrap();
        assert_eq!(c.get().scan.policy.disabled, ["x"]);
    }

    #[test]
    fn authz_cred_headers_take_header_names() {
        let d = Dirs::new("authz-cred");
        let c = d.load("", "");
        c.commit(
            Layer::Project,
            "authz.cred_headers",
            &Edit::Json(json!(["X-Corp-Key"])),
        )
        .unwrap();
        assert_eq!(c.get().authz.cred_headers, ["X-Corp-Key"]);
        let err = c
            .commit(
                Layer::Project,
                "authz.cred_headers",
                &Edit::Json(json!(["bad name"])),
            )
            .unwrap_err();
        assert!(err.to_string().contains("not a header name"), "{err}");
    }

    #[test]
    fn global_edits_from_two_daemons_both_stay() {
        let d = Dirs::new("two-daemons");
        let a = d.load("", "");
        let b = ConfigFile::load(d.0.join("other.toml"), Some(d.global()));
        a.commit(Layer::Global, "oast.poll_secs", &Edit::Set("9".into()))
            .unwrap();
        b.commit(Layer::Global, "scan.strength", &Edit::Set("high".into()))
            .unwrap();
        let want: toml::Table = "[oast]\npoll_secs = 9\n[scan]\nstrength = \"high\""
            .parse()
            .unwrap();
        assert_eq!(Dirs::table(d.global()), want);
        assert_eq!(b.get().oast.poll_secs, 9, "b saw a's edit when it saved");
    }

    #[test]
    fn proxy_listen_validates() {
        let d = Dirs::new("listen");
        let c = d.load("", "");
        assert!(c.set("proxy.listen", "nope").is_err());
        c.set("proxy.listen", "127.0.0.1:18080").unwrap();
        assert_eq!(c.get().proxy.listen, "127.0.0.1:18080");
        c.set("proxy.listen", "").unwrap();
        assert_eq!(c.get().proxy.listen, "");
    }

    #[test]
    fn listeners_round_trip() {
        let d = Dirs::new("listeners");
        let c = d.load("", "");
        let l = ListenerConfig {
            kind: "reverse".into(),
            listen: "127.0.0.1:18081".into(),
            target: "http://127.0.0.1:9000".into(),
            ..ListenerConfig::default()
        };
        c.update(|c| {
            c.proxy.listeners.push(l.clone());
            Ok(())
        })
        .unwrap();
        let again = ConfigFile::load(d.project(), Some(d.global()));
        assert_eq!(again.get().proxy.listeners, [l]);
    }

    #[test]
    fn a_broken_file_naming_a_tunnel_refuses_every_edit() {
        let d = Dirs::new("broken");
        let up = "[net]\nupstream = \"WireGuard://us\"\n";
        let unclosed = "[net]\npassthrough = [\n";
        let mistyped = "[net]\ninvisible = 1\n";
        for (global, project, bad) in [
            ("", &*format!("{up}passthrough = [\n"), d.project()),
            (&*format!("{up}passthrough = [\n"), "", d.global()),
            ("", &*format!("{up}invisible = 1\n"), d.project()),
            (mistyped, up, d.global()),
            (up, unclosed, d.project()),
        ] {
            let c = d.load(global, project);
            let refused = |r: Result<Config, CallError>| {
                let e = r.map(drop).expect_err("the file would be overwritten");
                assert!(e.message.contains(&*bad.to_string_lossy()), "{}", e.message);
                assert!(e.hint.contains("restart kaged"), "{}", e.hint);
            };
            let edit = Edit::Set("5".into());
            refused(c.update(|_| Ok(())));
            refused(c.commit(Layer::Project, "pacer.rps", &edit));
            refused(c.commit(Layer::Global, "pacer.rps", &edit));
            refused(c.preview(Layer::Project, "pacer.rps", &edit));
            assert_eq!(std::fs::read_to_string(d.global()).unwrap(), global);
            assert_eq!(std::fs::read_to_string(d.project()).unwrap(), project);
        }
        // One that cannot be read may name a tunnel (a directory: unreadable for root too).
        let c = d.load("", "");
        assert!(!c.may_name_tunnel());
        std::fs::remove_file(d.project()).unwrap();
        assert!(!c.may_name_tunnel(), "a missing file names nothing");
        std::fs::create_dir(d.project()).unwrap();
        let c = ConfigFile::load(d.project(), Some(d.global()));
        assert!(c.check_complete().is_err());
        std::fs::remove_dir(d.project()).unwrap();
        // Without a tunnel, or without a mistake, edits work as ever.
        for project in [unclosed, up] {
            d.load("", project).set("pacer.rps", "5").unwrap();
        }
    }

    #[test]
    fn net_upstream_dns_and_backup_keys() {
        let d = Dirs::new("netkeys");
        let c = d.load("", "");
        c.set("net.upstream", " socks5://127.0.0.1:1080 ").unwrap();
        assert_eq!(c.get().net.upstream, "socks5://127.0.0.1:1080");
        c.set("net.dns_strip_ech", "on").unwrap();
        assert!(c.get().net.dns_strip_ech);
        c.commit(
            Layer::Project,
            "net.dns_overrides",
            &Edit::Json(json!(["a.test => 10.1.2.3", {"name": "*.b.test", "ip": "::1"}])),
        )
        .unwrap();
        let o = c.get().net.dns_overrides;
        assert_eq!(
            (o[0].name.as_str(), o[0].ip.as_str()),
            ("a.test", "10.1.2.3")
        );
        assert_eq!(o[1].name, "*.b.test");
        assert_eq!(c.get().backup, BackupConfig::default());
        c.set("backup.interval_min", "30").unwrap();
        c.set("backup.keep", "3").unwrap();
        assert_eq!((c.get().backup.interval_min, c.get().backup.keep), (30, 3));
        for (k, v) in [("backup.keep", "0"), ("backup.interval_min", "x")] {
            assert!(c.set(k, v).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn repeater_limits_settable_within_range() {
        let d = Dirs::new("repeater");
        let c = d.load("", "");
        let r = c.get().repeater;
        assert_eq!((r.max_request_mib, r.max_response_mib), (64, 32));
        assert_eq!(replay_limits(&c.get()), kage_proxy::ReplayLimits::default());
        for v in ["0", "513", "x"] {
            let err = c.set("repeater.max_response_mib", v).unwrap_err();
            assert_eq!(err.code, "usage", "{v}: {err}");
        }
        c.set("repeater.max_response_mib", "128").unwrap();
        assert_eq!(c.get().repeater.max_response_mib, 128);
        assert_eq!(replay_limits(&c.get()).response, 128 << 20);
    }

    #[test]
    fn bad_values_rejected() {
        let d = Dirs::new("bad");
        let c = d.load("", "");
        assert!(
            c.commit(
                Layer::Project,
                "pools",
                &Edit::Json(json!({"x": {"max_concurrent": 0}}))
            )
            .is_err()
        );
        assert!(
            c.commit(
                Layer::Project,
                "net.routes",
                &Edit::Json(json!("not json ["))
            )
            .is_err()
        );
        for bad in [
            json!(["a.test => nope"]),
            json!(["a.test"]),
            json!([{"name": "", "ip": "1.2.3.4"}]),
        ] {
            assert!(
                c.commit(
                    Layer::Project,
                    "net.dns_overrides",
                    &Edit::Json(bad.clone())
                )
                .is_err(),
                "{bad}"
            );
        }
        assert!(c.commit(Layer::Project, "nope", &Edit::Unset).is_err());
        assert!(Dirs::table(d.project()).is_empty(), "nothing saved");
    }

    #[test]
    fn u64_values_above_i64_max_rejected_without_panic() {
        let d = Dirs::new("u64-bounds");
        let c = d.load("", "");
        let too_big = (i64::MAX as u64 + 1).to_string();
        for key in ["oast.poll_secs", "backup.interval_min"] {
            let err = c.set(key, &too_big).expect_err(key);
            assert_eq!(err.code, "usage", "{key}: {err}");
        }
        // Large in-range values (e.g. 100_000 used in integration tests) still work.
        c.set("oast.poll_secs", "100000").unwrap();
        assert_eq!(c.get().oast.poll_secs, 100_000);
        // `to_table` itself returns Err rather than panicking if an out-of-range u64 is supplied.
        let mut bad = Config::default();
        bad.oast.poll_secs = u64::MAX;
        assert!(to_table(&bad).is_err());
    }

    #[test]
    fn update_and_reads_refresh_global_changes_and_serialize_global_commits() {
        let d = Dirs::new("update-fresh");
        let a = d.load("", "");
        let b = ConfigFile::load(d.0.join("b.toml"), Some(d.global()));
        a.commit(
            Layer::Global,
            "net.passthrough",
            &Edit::Json(json!(["a.com"])),
        )
        .unwrap();
        // `raw`, `tables`, `inherited`, and `update` on daemon B must see daemon A's global edit.
        assert_eq!(b.raw().net.passthrough, ["a.com"]);
        assert!(b.tables().0.contains_key("net"));
        assert_eq!(b.inherited().net.passthrough, ["a.com"]);
        b.update(|cfg| {
            cfg.net.passthrough.push("b.com".into());
            Ok(())
        })
        .unwrap();
        assert_eq!(b.get().net.passthrough, ["a.com", "b.com"]);

        // Concurrent global commits from independent ConfigFile handles must not clobber each other.
        let c1 = ConfigFile::load(d.0.join("p1.toml"), Some(d.global()));
        let c2 = ConfigFile::load(d.0.join("p2.toml"), Some(d.global()));
        std::thread::scope(|s| {
            s.spawn(|| {
                c1.commit(Layer::Global, "scan.strength", &Edit::Set("high".into()))
                    .unwrap();
            });
            s.spawn(|| {
                c2.commit(Layer::Global, "backup.keep", &Edit::Set("12".into()))
                    .unwrap();
            });
        });
        let g = Dirs::table(d.global());
        assert_eq!(g["scan"]["strength"].as_str(), Some("high"));
        assert_eq!(g["backup"]["keep"].as_integer(), Some(12));
    }

    #[test]
    fn oast_settings_validate_domains_and_lengths() {
        let d = Dirs::new("oast-config");
        let c = d.load("", "");
        c.commit(
            Layer::Project,
            "oast.domains",
            &Edit::Json(json!([
                "Oast-A.Example.",
                "oast-b.example",
                "oast-a.example"
            ])),
        )
        .expect("domains");
        assert_eq!(c.get().oast.domains, ["oast-a.example", "oast-b.example"]);
        assert!(
            c.commit(
                Layer::Project,
                "oast.domains",
                &Edit::Json(json!(["http://not-a-domain"]))
            )
            .is_err(),
            "a URL is not a domain"
        );
        assert!(c.set("oast.id_length", "2").is_err(), "too small");
        assert!(c.set("oast.id_length", "61").is_err(), "too large");
        c.set("oast.id_length", "10")
            .expect("set correlation length");
        c.set("oast.nonce_length", "8").expect("set nonce length");
        assert_eq!(c.get().oast.id_length, 10);
        assert_eq!(c.get().oast.nonce_length, 8);
        assert!(
            c.preview(Layer::Project, "oast.nonce_length", &Edit::Set("60".into()))
                .is_err(),
            "10 + 60 is more than one DNS label"
        );
    }

    #[test]
    fn with_defaults_excludes_env_overrides() {
        let base = Config::default();
        let with_def = base.with_defaults();
        let with_env = base.effective_with(|k| match k {
            "KAGE_OAST_SERVER" => Some("https://env.example".to_owned()),
            "KAGE_FUMI_URL" => Some("https://fumi.env".to_owned()),
            _ => None,
        });
        assert_eq!(with_def.oast.server, "");
        assert_eq!(with_def.oast.poll_secs, 5);
        assert_eq!(with_def.fumi.url, "https://fumi.bitbytelab.dev");
        assert_eq!(with_env.oast.server, "https://env.example");
        assert_eq!(with_env.fumi.url, "https://fumi.env");
    }
}

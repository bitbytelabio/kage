//! `<data>/kage.toml`: per-project daemon settings (OAST server, fumi, browser engine…).
//! Environment variables override the file; secrets (tokens, API keys) live in the vault.

use std::path::PathBuf;
use std::sync::Mutex;

use kage_script::CallError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct OastConfig {
    /// Interactsh server (host or http(s) URL); also `KAGE_OAST_SERVER` / `INTERACTSH_SERVER`.
    pub server: String,
    /// Allow public Interactsh servers: a public `oast.server`, or, when `oast.server` is empty,
    /// the built-in pool oast.pro…oast.me (self-host preferred).
    pub allow_public: bool,
    /// Seconds between polls while probes are live (default 5).
    pub poll_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct FumiConfig {
    /// Pull API base URL; also `KAGE_FUMI_URL`.
    pub url: String,
    /// Catch-all domain Kage mints addresses under (`k-<random>@<domain>`).
    pub domain: String,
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
}

/// Scan policy (`scan.*`): rules turned off, alert filters, active-scan strength and the
/// confidence any automated finding needs to be filed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ScanConfig {
    /// Rule ids whose findings are never filed.
    pub disabled: Vec<String>,
    /// Applied in order; the first match wins.
    pub filters: Vec<AlertFilter>,
    /// low, medium or high (default medium).
    pub strength: String,
    /// tentative, firm or certain (default tentative).
    pub threshold: String,
}

/// Drops a finding or overrides its severity.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct AlertFilter {
    /// Exact rule id; `*` matches any.
    pub rule: String,
    /// Regex over the finding's URL; empty matches any.
    pub url: String,
    /// drop, info, low, medium, high or critical.
    pub action: String,
}

/// Values a `scan.strength` takes.
pub(crate) const STRENGTHS: &[&str] = &["low", "medium", "high"];
/// Values a `scan.threshold` takes, weakest first.
pub(crate) const THRESHOLDS: &[&str] = &["tentative", "firm", "certain"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub(crate) struct Config {
    pub oast: OastConfig,
    pub fumi: FumiConfig,
    pub browser: BrowserConfig,
    pub captcha: CaptchaConfig,
    pub pacer: PacerConfig,
    pub net: NetConfig,
    pub scan: ScanConfig,
    /// Resource pools by name; `default` always exists.
    pub pools: std::collections::BTreeMap<String, PoolConfig>,
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

impl Config {
    /// With environment overrides applied.
    pub(crate) fn effective(&self) -> Self {
        let mut c = self.clone();
        if let Some(v) = env("KAGE_OAST_SERVER").or_else(|| env("INTERACTSH_SERVER")) {
            c.oast.server = v;
        }
        if let Some(v) = env("KAGE_FUMI_URL") {
            c.fumi.url = v;
        }
        if let Some(v) = env("KAGE_FUMI_DOMAIN") {
            c.fumi.domain = v;
        }
        if let Some(v) = env("KAGE_CAPTCHA_API") {
            c.captcha.api = v;
        }
        if c.oast.poll_secs == 0 {
            c.oast.poll_secs = 5;
        }
        // A hand-edited kage.toml may hold any float: an invalid rate falls back to the default.
        if c.pacer
            .rps
            .is_some_and(|v| crate::pacer::check_rps(v).is_err())
        {
            c.pacer.rps = Some(10.0);
        }
        if c.fumi.url.is_empty() {
            c.fumi.url = "https://fumi.bitbytelab.dev".to_owned();
        }
        if c.fumi.domain.is_empty() {
            c.fumi.domain = "bitbytelab.dev".to_owned();
        }
        if c.browser.engine.is_empty() {
            c.browser.engine = "shardx-cdn".to_owned();
        }
        if c.captcha.cap == 0 {
            c.captcha.cap = 50;
        }
        if c.pacer.rps.is_none() {
            c.pacer.rps = Some(10.0);
        }
        if c.captcha.api.is_empty() {
            c.captcha.api = "https://api.2captcha.com".to_owned();
        }
        if c.scan.strength.is_empty() {
            c.scan.strength = "medium".to_owned();
        }
        if c.scan.threshold.is_empty() {
            c.scan.threshold = "tentative".to_owned();
        }
        c.pools.entry("default".to_owned()).or_default();
        c
    }
}

pub(crate) struct ConfigFile {
    path: PathBuf,
    cfg: Mutex<Config>,
}

/// Settable keys: `section.key`.
pub(crate) const KEYS: &[&str] = &[
    "oast.server",
    "oast.allow_public",
    "oast.poll_secs",
    "fumi.url",
    "fumi.domain",
    "browser.engine",
    "browser.widevine",
    "captcha.api",
    "captcha.cap",
    "pacer.rps",
    "net.verify_upstream",
    "net.invisible",
    "scan.strength",
    "scan.threshold",
];

impl ConfigFile {
    pub(crate) fn load(path: PathBuf) -> Self {
        let cfg = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| toml::from_str(&raw).ok())
            .unwrap_or_default();
        Self {
            path,
            cfg: Mutex::new(cfg),
        }
    }

    /// The settings with environment overrides.
    pub(crate) fn get(&self) -> Config {
        self.cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .effective()
    }

    /// The file's own settings.
    pub(crate) fn raw(&self) -> Config {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn apply_key(c: &mut Config, key: &str, value: &str) -> Result<(), CallError> {
        let b = |v: &str| match v {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" | "" => Ok(false),
            _ => Err(CallError::usage(format!("{key} must be true or false"))),
        };
        match key {
            "oast.server" => c.oast.server = value.to_owned(),
            "oast.allow_public" => c.oast.allow_public = b(value)?,
            "oast.poll_secs" => {
                c.oast.poll_secs = value
                    .parse()
                    .map_err(|_| CallError::usage("poll_secs must be an integer"))?
            }
            "fumi.url" => c.fumi.url = value.to_owned(),
            "fumi.domain" => c.fumi.domain = value.to_owned(),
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
            "scan.strength" => {
                if !STRENGTHS.contains(&value) {
                    return Err(CallError::usage(
                        "scan.strength must be low, medium or high",
                    ));
                }
                c.scan.strength = value.to_owned();
            }
            "scan.threshold" => {
                if !THRESHOLDS.contains(&value) {
                    return Err(CallError::usage(
                        "scan.threshold must be tentative, firm or certain",
                    ));
                }
                c.scan.threshold = value.to_owned();
            }
            "pacer.rps" => {
                let v: f64 = value
                    .parse()
                    .map_err(|_| CallError::usage("pacer.rps must be a number (0 = unpaced)"))?;
                c.pacer.rps = Some(crate::pacer::check_rps(v)?);
            }
            _ => {
                return Err(CallError::usage(format!("unknown config key {key:?}"))
                    .with_hint(format!("keys: {}", KEYS.join(", "))));
            }
        }
        Ok(())
    }

    pub(crate) fn set(&self, key: &str, value: &str) -> Result<(), CallError> {
        let mut c = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = c.clone();
        Self::apply_key(&mut next, key, value)?;
        Self::write(&self.path, &next)?;
        *c = next;
        Ok(())
    }

    /// Edits the file's settings with `f` and saves them; nothing changes when `f` fails.
    pub(crate) fn update(
        &self,
        f: impl FnOnce(&mut Config) -> Result<(), CallError>,
    ) -> Result<Config, CallError> {
        let mut c = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = c.clone();
        f(&mut next)?;
        Self::write(&self.path, &next)?;
        *c = next.clone();
        Ok(next)
    }

    fn write(path: &std::path::Path, c: &Config) -> Result<(), CallError> {
        let raw = toml::to_string_pretty(c).map_err(|e| CallError::runtime(e.to_string()))?;
        kage_rpc::paths::write_atomic_0600(path, raw.as_bytes())
            .map_err(|e| CallError::runtime(format!("write kage.toml: {e}")))
    }
}

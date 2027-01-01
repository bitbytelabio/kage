//! Kage (daemon) settings as the Settings dialog shows them: the `config.show` reply, where
//! each value comes from, and list keys as editable text (one item per line).

use serde::Deserialize;
use serde_json::{Map, Value, json};

/// The settings file an edit goes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) enum Layer {
    Global,
    #[default]
    Project,
}

impl Layer {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Layer::Global => "global",
            Layer::Project => "project",
        }
    }
}

/// `config.show`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct KageConfig {
    /// Global ⊕ project ⊕ environment ⊕ defaults.
    pub effective: Value,
    /// What a project without its own value sees.
    pub inherited: Value,
    /// The global file as written.
    pub global: Value,
    /// The project file as written.
    pub project: Value,
    /// Keys an environment variable overrides.
    pub env: Vec<String>,
    pub paths: Paths,
    /// Keys that apply when kaged restarts.
    pub restart: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Paths {
    pub global: Option<String>,
    pub project: String,
}

/// Where a shown value comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Source {
    Default,
    Global,
    Project,
    Env,
}

/// `v` at the dotted `key`.
pub(super) fn at<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    key.split('.').try_fold(v, |v, k| v.get(k))
}

impl KageConfig {
    /// The value the layer's page shows: the effective one for the project, the inherited
    /// one for the global layer.
    pub(super) fn shown(&self, layer: Layer, key: &str) -> Option<&Value> {
        if SECRET_KEYS.contains(&key) {
            return None;
        }
        at(
            match layer {
                Layer::Global => &self.inherited,
                Layer::Project => &self.effective,
            },
            key,
        )
    }

    pub(super) fn source(&self, layer: Layer, key: &str) -> Source {
        let layer = key_layer(layer, key);
        if layer == Layer::Project {
            if self.env.iter().any(|k| k == key) {
                return Source::Env;
            }
            if at(&self.project, key).is_some() {
                return Source::Project;
            }
        }
        if at(&self.global, key).is_some() {
            Source::Global
        } else {
            Source::Default
        }
    }

    /// Whether the layer's file sets `key` (so it can be reset).
    pub(super) fn is_set(&self, layer: Layer, key: &str) -> bool {
        let layer = key_layer(layer, key);
        at(
            match layer {
                Layer::Global => &self.global,
                Layer::Project => &self.project,
            },
            key,
        )
        .is_some()
    }
}

/// What saving `text` into text field `key` on `layer` sends (`Some(Some(v))` for
/// `config.set`, `Some(None)` for `config.unset`, `None` when unchanged).
pub(super) fn plan_field_save(
    cfg: &KageConfig,
    layer: Layer,
    key: &str,
    text: &str,
) -> Option<Option<Value>> {
    let text = text.trim();
    if text == scalar_text(cfg.shown(layer, key)) {
        return None;
    }
    Some((!text.is_empty() || !cfg.is_set(layer, key)).then(|| json!(text)))
}

/// What choosing "Direct" as `net.upstream` of `layer` sends, as [`plan_field_save`]: the layer's
/// value is removed, or set empty where the global one would apply again.
pub(super) fn plan_direct_save(cfg: &KageConfig, layer: Layer) -> Option<Option<Value>> {
    let key = "net.upstream";
    if scalar_text(cfg.shown(layer, key)).is_empty() {
        return None;
    }
    let inherits = layer == Layer::Project && !scalar_text(at(&cfg.global, key)).is_empty();
    Some(inherits.then(|| json!("")))
}

/// A scalar setting as text.
pub(super) fn scalar_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => String::new(),
        Some(other) => other.to_string(),
    }
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_default()
}

/// A list setting as text, one item per line.
pub(super) fn list_text(key: &str, v: Option<&Value>) -> String {
    let Some(v) = v else {
        return String::new();
    };
    let lines: Vec<String> = match key {
        "net.routes" => items(v)
            .map(|r| format!("{} => {}", str_of(r, "host"), str_of(r, "proxy")))
            .collect(),
        "net.dns_overrides" => items(v)
            .map(|r| format!("{} => {}", str_of(r, "name"), str_of(r, "ip")))
            .collect(),
        "scan.filters" => items(v)
            .map(|f| {
                let mut line = format!("{} {}", str_of(f, "rule"), str_of(f, "action"));
                let url = str_of(f, "url");
                if !url.is_empty() {
                    line.push(' ');
                    line.push_str(url);
                }
                line
            })
            .collect(),
        "net.client_certs" => items(v)
            .map(|c| {
                let mut line = format!("{} cert={}", str_of(c, "host"), str_of(c, "cert"));
                let key = str_of(c, "key");
                if !key.is_empty() {
                    line.push_str(&format!(" key={key}"));
                }
                if c.get("pkcs11").is_some_and(|p| !p.is_null()) {
                    line.push_str(" pkcs11");
                }
                line
            })
            .collect(),
        "pools" => {
            let mut pools: Vec<(&String, &Value)> = v
                .as_object()
                .map(|m| m.iter().collect())
                .unwrap_or_default();
            pools.sort_by_key(|(name, _)| *name);
            pools
                .into_iter()
                .map(|(name, p)| {
                    let num = |k: &str| p.get(k).map(Value::to_string).unwrap_or_default();
                    let on: Vec<String> = items(p.get("backoff_on").unwrap_or(&Value::Null))
                        .map(Value::to_string)
                        .collect();
                    let backoff = p.get("backoff").and_then(Value::as_bool).unwrap_or(true);
                    format!(
                        "{name} max_concurrent={} delay_ms={} jitter_ms={} backoff={} backoff_on={} max_backoff_secs={}",
                        num("max_concurrent"),
                        num("delay_ms"),
                        num("jitter_ms"),
                        if backoff { "on" } else { "off" },
                        on.join(","),
                        num("max_backoff_secs"),
                    )
                })
                .collect()
        }
        _ => items(v)
            .map(|s| s.as_str().map_or_else(|| s.to_string(), str::to_owned))
            .collect(),
    };
    lines.join("\n")
}

fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

const FILTER_ACTIONS: [&str; 6] = ["drop", "info", "low", "medium", "high", "critical"];
const POOL_NUMBERS: [&str; 4] = [
    "max_concurrent",
    "delay_ms",
    "jitter_ms",
    "max_backoff_secs",
];

/// Text from [`list_text`] back to the JSON `config.set` takes; blank lines are skipped.
pub(super) fn parse_list(key: &str, text: &str) -> Result<Value, String> {
    let lines = text
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty());
    match key {
        "net.client_certs" => {
            Err("client certificates are managed with net.cert_add / net.cert_rm".into())
        }
        "net.routes" => lines
            .map(|(n, l)| match l.split_once("=>") {
                Some((host, proxy)) if !host.trim().is_empty() && !proxy.trim().is_empty() => {
                    Ok(json!({"host": host.trim(), "proxy": proxy.trim()}))
                }
                _ => Err(format!("line {n}: write host => proxy (or direct)")),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Value::from),
        "net.dns_overrides" => lines
            .map(|(n, l)| match l.split_once("=>") {
                Some((name, ip))
                    if !name.trim().is_empty() && ip.trim().parse::<std::net::IpAddr>().is_ok() =>
                {
                    Ok(json!({"name": name.trim(), "ip": ip.trim()}))
                }
                _ => Err(format!(
                    "line {n}: write name => ip (an IPv4 or IPv6 address)"
                )),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Value::from),
        "scan.filters" => lines
            .map(|(n, l)| {
                let mut words = l.split_whitespace();
                let rule = words.next().unwrap_or_default();
                let action = words.next().unwrap_or_default();
                if !FILTER_ACTIONS.contains(&action) {
                    return Err(format!(
                        "line {n}: action must be drop, info, low, medium, high or critical"
                    ));
                }
                let url = words.collect::<Vec<_>>().join(" ");
                Ok(json!({"rule": rule, "action": action, "url": url}))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Value::from),
        "pools" => {
            let mut pools = Map::new();
            for (n, l) in lines {
                let mut words = l.split_whitespace();
                let name = words.next().unwrap_or_default();
                let mut pool = Map::new();
                for word in words {
                    let (k, v) = word
                        .split_once('=')
                        .ok_or_else(|| format!("line {n}: write field=value, not {word:?}"))?;
                    let value = match k {
                        _ if POOL_NUMBERS.contains(&k) => v
                            .parse::<u64>()
                            .map(Value::from)
                            .map_err(|_| format!("line {n}: {k} must be a whole number"))?,
                        "backoff" => match v {
                            "on" | "true" => Value::Bool(true),
                            "off" | "false" => Value::Bool(false),
                            _ => return Err(format!("line {n}: backoff must be on or off")),
                        },
                        "backoff_on" => v
                            .split(',')
                            .filter(|s| !s.trim().is_empty())
                            .map(|s| {
                                s.trim().parse::<u16>().map(Value::from).map_err(|_| {
                                    format!("line {n}: backoff_on holds HTTP statuses, got {s:?}")
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?
                            .into(),
                        _ => return Err(format!("line {n}: unknown pool field {k}")),
                    };
                    pool.insert(k.to_owned(), value);
                }
                pools.insert(name.to_owned(), Value::Object(pool));
            }
            Ok(Value::Object(pools))
        }
        _ => Ok(lines.map(|(_, l)| Value::from(l)).collect()),
    }
}

/// Text keys of the Kage pages, with their placeholders.
pub(super) const TEXT_KEYS: [(&str, &str); 17] = [
    ("proxy.listen", "127.0.0.1:8080"),
    (
        "net.upstream",
        "http://proxy:3128 | socks5h://…  (empty: kaged's --upstream)",
    ),
    ("pacer.rps", "10"),
    ("oast.server", "self-hosted Interactsh: host or https://…"),
    ("oast.token", "Interactsh API key (write-only)"),
    ("oast.id_length", "0 (measured)"),
    ("oast.nonce_length", "0 (measured)"),
    ("oast.poll_secs", "5"),
    ("fumi.token", "fumi API token (write-only)"),
    ("captcha.api", "https://api.2captcha.com"),
    ("captcha.api_key", "2Captcha API key (write-only)"),
    ("captcha.cap", "50"),
    ("browser.engine", "shardx-cdn"),
    (
        "backup.interval_min",
        "0 (off): minutes between automatic backups",
    ),
    ("backup.keep", "10"),
    ("repeater.max_request_mib", "64"),
    ("repeater.max_response_mib", "32"),
];

/// Keys the daemon keeps in the global file only and never shows (`config.show` → "********"):
/// edited on either tab, always saved to the global layer, the field stays empty (write-only).
pub(super) const SECRET_KEYS: [&str; 3] = ["oast.token", "fumi.token", "captcha.api_key"];

/// The layer an edit of `key` goes to from the `layer` tab.
pub(super) fn key_layer(layer: Layer, key: &str) -> Layer {
    if SECRET_KEYS.contains(&key) {
        Layer::Global
    } else {
        layer
    }
}

/// List keys managed through table editors rather than raw-line text boxes.
pub(super) const STRUCTURED_LIST_KEYS: [&str; 3] = ["net.routes", "net.dns_overrides", "pools"];

/// One resource pool row from `config.show` (`pools`) or `pool.set`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PoolEntry {
    pub name: String,
    pub max_concurrent: u32,
    pub delay_ms: u64,
    pub jitter_ms: u64,
    pub backoff: bool,
    pub backoff_on: Vec<u16>,
    pub max_backoff_secs: u64,
}

impl Default for PoolEntry {
    fn default() -> Self {
        Self {
            name: String::new(),
            max_concurrent: 32,
            delay_ms: 0,
            jitter_ms: 0,
            backoff: true,
            backoff_on: vec![429, 503],
            max_backoff_secs: 60,
        }
    }
}

/// Editable string values for the resource pool form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PoolDraft {
    pub name: String,
    pub max_concurrent: String,
    pub delay_ms: String,
    pub jitter_ms: String,
    pub backoff: bool,
    pub backoff_on: String,
    pub max_backoff: String,
}

/// One upstream proxy route (`host => proxy`) in first-match order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RouteEntry {
    pub host: String,
    pub proxy: String,
}

/// One DNS-mode override (`name => ip`) in first-match order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DnsOverrideEntry {
    pub name: String,
    pub ip: String,
}

/// Returns whether `name` satisfies `pool.set`'s naming rule (1–32 of `[a-z0-9_-]`).
pub(super) fn valid_pool_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Reads the sorted resource pool rows from a `config.show` `pools` object.
pub(super) fn pools_from_value(v: Option<&Value>) -> Vec<PoolEntry> {
    let Some(map) = v.and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut names: Vec<&String> = map.keys().collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let p = map.get(name)?.as_object()?;
            let d = PoolEntry::default();
            let backoff_on = match p.get("backoff_on") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|n| u16::try_from(n).ok())
                    .collect(),
                _ => d.backoff_on,
            };
            Some(PoolEntry {
                name: name.clone(),
                max_concurrent: p
                    .get("max_concurrent")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(d.max_concurrent),
                delay_ms: p
                    .get("delay_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(d.delay_ms),
                jitter_ms: p
                    .get("jitter_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(d.jitter_ms),
                backoff: p
                    .get("backoff")
                    .and_then(Value::as_bool)
                    .unwrap_or(d.backoff),
                backoff_on,
                max_backoff_secs: p
                    .get("max_backoff_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(d.max_backoff_secs),
            })
        })
        .collect()
}

pub(super) fn pool_draft_from_entry(p: &PoolEntry) -> PoolDraft {
    let statuses: Vec<String> = p.backoff_on.iter().map(u16::to_string).collect();
    PoolDraft {
        name: p.name.clone(),
        max_concurrent: p.max_concurrent.to_string(),
        delay_ms: p.delay_ms.to_string(),
        jitter_ms: p.jitter_ms.to_string(),
        backoff: p.backoff,
        backoff_on: statuses.join(","),
        max_backoff: p.max_backoff_secs.to_string(),
    }
}

fn parse_u64_range(label: &str, raw: &str, lo: u64, hi: u64) -> Result<u64, String> {
    let n = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} must be a whole number between {lo} and {hi}."))?;
    if !(lo..=hi).contains(&n) {
        return Err(format!("{label} must be between {lo} and {hi}, got {n}."));
    }
    Ok(n)
}

/// Validates and converts pool form inputs into a [`PoolEntry`].
pub(super) fn parse_pool_draft(d: &PoolDraft) -> Result<PoolEntry, String> {
    let name = d.name.trim();
    if !valid_pool_name(name) {
        return Err("Pool name must be 1–32 lowercase letters, digits, '-' or '_'.".into());
    }
    let max_concurrent = u32::try_from(parse_u64_range(
        "Max concurrent",
        &d.max_concurrent,
        1,
        256,
    )?)
    .map_err(|_| "Max concurrent must be between 1 and 256.".to_owned())?;
    let delay_ms = parse_u64_range("Delay (ms)", &d.delay_ms, 0, 600_000)?;
    let jitter_ms = parse_u64_range("Jitter (ms)", &d.jitter_ms, 0, 600_000)?;
    let mut backoff_on = Vec::new();
    for part in d.backoff_on.split(',') {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        let code = s
            .parse::<u16>()
            .ok()
            .filter(|c| (100..=599).contains(c))
            .ok_or_else(|| {
                format!("Back-off statuses must be HTTP status codes (100–599), got {s:?}.")
            })?;
        backoff_on.push(code);
    }
    backoff_on.sort_unstable();
    backoff_on.dedup();
    let max_backoff_secs = parse_u64_range("Max back-off (s)", &d.max_backoff, 1, 3600)?;
    Ok(PoolEntry {
        name: name.to_owned(),
        max_concurrent,
        delay_ms,
        jitter_ms,
        backoff: d.backoff,
        backoff_on,
        max_backoff_secs,
    })
}

/// Serializes `p` in `config.show` / `config.set` shape (`max_backoff_secs`).
pub(super) fn pool_to_config_value(p: &PoolEntry) -> Value {
    json!({
        "max_concurrent": p.max_concurrent,
        "delay_ms": p.delay_ms,
        "jitter_ms": p.jitter_ms,
        "backoff": p.backoff,
        "backoff_on": p.backoff_on,
        "max_backoff_secs": p.max_backoff_secs,
    })
}

/// Serializes `p` in `pool.set` RPC shape (`max_backoff`).
pub(super) fn pool_to_set_args(p: &PoolEntry) -> Value {
    json!({
        "name": p.name,
        "max_concurrent": p.max_concurrent,
        "delay_ms": p.delay_ms,
        "jitter_ms": p.jitter_ms,
        "backoff": p.backoff,
        "backoff_on": p.backoff_on,
        "max_backoff": p.max_backoff_secs,
    })
}

/// Returns a copy of the `base` pools map with `entry` inserted or replaced, preserving siblings.
pub(super) fn pools_map_with_entry(base: Option<&Value>, entry: &PoolEntry) -> Value {
    let mut map = base.and_then(Value::as_object).cloned().unwrap_or_default();
    map.insert(entry.name.clone(), pool_to_config_value(entry));
    Value::Object(map)
}

pub(super) fn routes_from_value(v: Option<&Value>) -> Vec<RouteEntry> {
    let Some(val) = v else {
        return Vec::new();
    };
    items(val)
        .map(|r| RouteEntry {
            host: str_of(r, "host").to_owned(),
            proxy: str_of(r, "proxy").to_owned(),
        })
        .collect()
}

pub(super) fn routes_to_value(entries: &[RouteEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|r| json!({"host": r.host, "proxy": r.proxy}))
            .collect(),
    )
}

pub(super) fn parse_route_draft(host: &str, proxy: &str) -> Result<RouteEntry, String> {
    let host = host.trim();
    let proxy = proxy.trim();
    if host.is_empty() {
        return Err("Enter a host rule (for example *.corp or api.example.com).".into());
    }
    if proxy.is_empty() {
        return Err("Choose where the host's traffic goes, or enter a proxy URL.".into());
    }
    Ok(RouteEntry {
        host: host.to_owned(),
        proxy: proxy.to_owned(),
    })
}

pub(super) fn dns_from_value(v: Option<&Value>) -> Vec<DnsOverrideEntry> {
    let Some(val) = v else {
        return Vec::new();
    };
    items(val)
        .map(|r| DnsOverrideEntry {
            name: str_of(r, "name").to_owned(),
            ip: str_of(r, "ip").to_owned(),
        })
        .collect()
}

pub(super) fn dns_to_value(entries: &[DnsOverrideEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|r| json!({"name": r.name, "ip": r.ip}))
            .collect(),
    )
}

pub(super) fn parse_dns_draft(name: &str, ip: &str) -> Result<DnsOverrideEntry, String> {
    let raw_name = name.trim();
    let trimmed = raw_name.trim_end_matches('.');
    let bare = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    if bare.is_empty() || bare.contains(['*', ' ', '/']) {
        return Err("Enter a domain name like host.example or *.example.".into());
    }
    let ip = ip.trim();
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err("Enter a valid IPv4 or IPv6 address.".into());
    }
    Ok(DnsOverrideEntry {
        name: raw_name.to_owned(),
        ip: ip.to_owned(),
    })
}

/// One edit of a first-match list, naming the rows it was made on: it is applied to the list
/// kaged holds when saving, so what another client (the CLI, an agent) changed since the list
/// was shown stays.
#[derive(Clone, Debug)]
enum ListOp<T> {
    Add(T),
    Replace {
        ix: usize,
        old: T,
        new: T,
    },
    Remove {
        ix: usize,
        old: T,
    },
    /// Puts `row` where `past` is.
    Move {
        from: usize,
        row: T,
        to: usize,
        past: T,
    },
}

/// The index of `row` in `rows`: `ix`, where it was shown, when it is still there.
fn locate<T: PartialEq>(rows: &[T], ix: usize, row: &T) -> Option<usize> {
    if rows.get(ix) == Some(row) {
        return Some(ix);
    }
    rows.iter().position(|r| r == row)
}

/// Keeps `slot`, an index into `old`, on the same row of `new`; `None` when it is gone.
fn relocate<T: PartialEq>(slot: &mut Option<usize>, old: &[T], new: &[T]) {
    *slot = slot.and_then(|ix| locate(new, ix, old.get(ix)?));
}

impl<T: PartialEq> ListOp<T> {
    fn apply(self, rows: &mut Vec<T>) {
        match self {
            Self::Add(new) => rows.push(new),
            // Deleted by another client meanwhile: what was typed is a new row.
            Self::Replace { ix, old, new } => match locate(rows, ix, &old) {
                Some(at) => rows[at] = new,
                None => rows.push(new),
            },
            Self::Remove { ix, old } => {
                if let Some(at) = locate(rows, ix, &old) {
                    rows.remove(at);
                }
            }
            Self::Move {
                from,
                row,
                to,
                past,
            } => {
                if let (Some(from), Some(to)) = (locate(rows, from, &row), locate(rows, to, &past))
                {
                    let row = rows.remove(from);
                    rows.insert(to, row);
                }
            }
        }
    }
}

pub(super) use view::StructuredForms;

/// List keys edited as text, with their placeholders.
pub(super) const LIST_KEYS: [(&str, &str); 10] = [
    (
        "oast.domains",
        "one domain per line, e.g. oast-a.example.com",
    ),
    (
        "net.dns_overrides",
        "name => ip   (name: host.example or *.example)",
    ),
    ("net.passthrough", "one host rule per line"),
    (
        "net.intercept_only",
        "one host rule per line (empty: decrypt every host)",
    ),
    (
        "net.ca_certs",
        "one PEM path per line (relative to the project)",
    ),
    (
        "net.routes",
        "host => http://proxy:port | socks5h://… | direct",
    ),
    ("scan.disabled", "one rule id per line"),
    (
        "scan.filters",
        "rule action [url-regex]   action: drop | info | low | medium | high | critical",
    ),
    (
        "authz.cred_headers",
        "one header name per line, e.g. X-Tenant-Key",
    ),
    (
        "pools",
        "name max_concurrent=32 delay_ms=0 jitter_ms=0 backoff=on backoff_on=429,503 max_backoff_secs=60",
    ),
];

/// The Settings dialog's Kage pages: rows that read `config.show` and save through
/// `config.set` / `config.unset` in the selected layer.
mod view {
    use gpui::component::{input::Editor, switch::Switch};
    #[cfg(test)]
    use std::prelude::v1::test;

    use super::super::*;
    use super::{
        DnsOverrideEntry, KageConfig, Layer, ListOp, PoolDraft, PoolEntry, RouteEntry, Source, at,
        dns_from_value, dns_to_value, key_layer, list_text, parse_dns_draft, parse_list,
        parse_pool_draft, parse_route_draft, plan_direct_save, plan_field_save,
        pool_draft_from_entry, pool_to_set_args, pools_from_value, pools_map_with_entry, relocate,
        routes_from_value, routes_to_value, scalar_text,
    };
    use settings::{Page, heading, page_of};
    use wireguard::{Place, Upstream, UpstreamLabel, without_password};

    /// The label column of the Kage pages: fits "Repeater response cap (MiB)" and its help.
    const LABEL_W: f32 = 210.;

    /// Structured settings section targeted by an async save or delete call.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StructuredSection {
        Pools,
        Routes,
        Dns,
    }

    impl StructuredSection {
        fn key(self) -> &'static str {
            match self {
                Self::Pools => "pools",
                Self::Routes => "net.routes",
                Self::Dns => "net.dns_overrides",
            }
        }
    }

    /// Cached rows and inline editor state for resource pools, upstream routes, and DNS
    /// overrides.
    pub(in super::super) struct StructuredForms {
        pools: Vec<PoolEntry>,
        routes: Vec<RouteEntry>,
        dns: Vec<DnsOverrideEntry>,
        pool_open: bool,
        pool_editing: Option<String>,
        pool_name: Entity<InputState>,
        pool_max_concurrent: Entity<InputState>,
        pool_delay_ms: Entity<InputState>,
        pool_jitter_ms: Entity<InputState>,
        pool_backoff: bool,
        pool_backoff_on: Entity<InputState>,
        pool_max_backoff: Entity<InputState>,
        pool_error: Option<String>,
        pool_confirm_rm: Option<String>,
        route_open: bool,
        route_editing: Option<usize>,
        route_host: Entity<InputState>,
        route_proxy: Entity<InputState>,
        route_error: Option<String>,
        route_confirm_rm: Option<usize>,
        dns_open: bool,
        dns_editing: Option<usize>,
        dns_name: Entity<InputState>,
        dns_ip: Entity<InputState>,
        dns_error: Option<String>,
        dns_confirm_rm: Option<usize>,
    }

    impl StructuredForms {
        pub(in super::super) fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
            let route_proxy = field(
                "http://proxy:3128 | socks5h://… | wireguard://… | direct",
                window,
                cx,
            );
            cx.subscribe(&route_proxy, |_, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::Change) {
                    cx.notify();
                }
            })
            .detach();
            Self {
                pools: Vec::new(),
                routes: Vec::new(),
                dns: Vec::new(),
                pool_open: false,
                pool_editing: None,
                pool_name: field("slow-api (a–z, 0–9, - or _)", window, cx),
                pool_max_concurrent: field("32", window, cx),
                pool_delay_ms: field("0", window, cx),
                pool_jitter_ms: field("0", window, cx),
                pool_backoff: true,
                pool_backoff_on: field("429,503 (empty for none)", window, cx),
                pool_max_backoff: field("60", window, cx),
                pool_error: None,
                pool_confirm_rm: None,
                route_open: false,
                route_editing: None,
                route_host: field("*.corp or api.example.com", window, cx),
                route_proxy,
                route_error: None,
                route_confirm_rm: None,
                dns_open: false,
                dns_editing: None,
                dns_name: field("host.example or *.example", window, cx),
                dns_ip: field("127.0.0.1 or ::1", window, cx),
                dns_error: None,
                dns_confirm_rm: None,
            }
        }

        pub(in super::super) fn sync(&mut self, cfg: &KageConfig, layer: Layer) {
            self.pools = pools_from_value(cfg.shown(layer, "pools"));
            let routes = routes_from_value(cfg.shown(layer, "net.routes"));
            for slot in [&mut self.route_editing, &mut self.route_confirm_rm] {
                relocate(slot, &self.routes, &routes);
            }
            self.routes = routes;
            let dns = dns_from_value(cfg.shown(layer, "net.dns_overrides"));
            for slot in [&mut self.dns_editing, &mut self.dns_confirm_rm] {
                relocate(slot, &self.dns, &dns);
            }
            self.dns = dns;
        }

        pub(in super::super) fn reset_ui(&mut self) {
            self.pool_open = false;
            self.pool_editing = None;
            self.pool_error = None;
            self.pool_confirm_rm = None;
            self.route_open = false;
            self.route_editing = None;
            self.route_error = None;
            self.route_confirm_rm = None;
            self.dns_open = false;
            self.dns_editing = None;
            self.dns_error = None;
            self.dns_confirm_rm = None;
        }

        pub(in super::super) fn route_proxy(&self) -> &Entity<InputState> {
            &self.route_proxy
        }

        fn clear_confirm(&mut self, section: StructuredSection) {
            match section {
                StructuredSection::Pools => self.pool_confirm_rm = None,
                StructuredSection::Routes => self.route_confirm_rm = None,
                StructuredSection::Dns => self.dns_confirm_rm = None,
            }
        }

        fn apply_pool_draft(&mut self, d: PoolDraft, window: &mut Window, cx: &mut App) {
            fill(&self.pool_name, d.name, window, cx);
            fill(&self.pool_max_concurrent, d.max_concurrent, window, cx);
            fill(&self.pool_delay_ms, d.delay_ms, window, cx);
            fill(&self.pool_jitter_ms, d.jitter_ms, window, cx);
            self.pool_backoff = d.backoff;
            fill(&self.pool_backoff_on, d.backoff_on, window, cx);
            fill(&self.pool_max_backoff, d.max_backoff, window, cx);
        }

        fn read_pool_draft(&self, cx: &App) -> PoolDraft {
            let name = self
                .pool_editing
                .clone()
                .unwrap_or_else(|| self.pool_name.read(cx).value().to_string());
            PoolDraft {
                name,
                max_concurrent: self.pool_max_concurrent.read(cx).value().to_string(),
                delay_ms: self.pool_delay_ms.read(cx).value().to_string(),
                jitter_ms: self.pool_jitter_ms.read(cx).value().to_string(),
                backoff: self.pool_backoff,
                backoff_on: self.pool_backoff_on.read(cx).value().to_string(),
                max_backoff: self.pool_max_backoff.read(cx).value().to_string(),
            }
        }

        fn set_error(&mut self, section: StructuredSection, error: Option<String>) {
            match section {
                StructuredSection::Pools => self.pool_error = error,
                StructuredSection::Routes => self.route_error = error,
                StructuredSection::Dns => self.dns_error = error,
            }
        }

        fn close_section(&mut self, section: StructuredSection) {
            match section {
                StructuredSection::Pools => {
                    self.pool_open = false;
                    self.pool_editing = None;
                    self.pool_confirm_rm = None;
                    self.pool_error = None;
                }
                StructuredSection::Routes => {
                    self.route_open = false;
                    self.route_editing = None;
                    self.route_confirm_rm = None;
                    self.route_error = None;
                }
                StructuredSection::Dns => {
                    self.dns_open = false;
                    self.dns_editing = None;
                    self.dns_confirm_rm = None;
                    self.dns_error = None;
                }
            }
        }
    }

    /// How [`Desktop::set_config`] treats unsaved drafts.
    #[derive(PartialEq, Eq)]
    enum Refill {
        All,
        /// Keep text changed since the save was submitted, even after the field lost focus.
        KeepEdits {
            submitted: Option<(&'static str, SharedString)>,
        },
    }

    impl Refill {
        fn keep(&self, key: &str, current: &str, previous: impl FnOnce() -> String) -> bool {
            match self {
                Self::All => false,
                Self::KeepEdits {
                    submitted: Some((saved, text)),
                } if *saved == key => current != text.as_ref(),
                Self::KeepEdits { .. } => current != previous(),
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn save_reply_preserves_later_edits_to_the_same_or_another_field() {
        let key = "net.upstream";
        let sent = "wireguard://jp,us?mode=rotate";
        let reply = Refill::KeepEdits {
            submitted: Some((key, sent.into())),
        };
        let old = || "http://user:p%40ss@proxy:80/?x=1".to_owned();
        assert!(reply.keep(key, &old(), old), "typed the old URL again");
        assert!(reply.keep(key, "wireguard://us,jp", old));
        assert!(!reply.keep(key, sent, old));
        assert!(reply.keep("net.ca_certs", "new.pem", || "old.pem".into()));
        assert!(!reply.keep("net.ca_certs", "old.pem", || "old.pem".into()));
    }

    fn id(prefix: &str, key: &str) -> ElementId {
        ElementId::Name(format!("{prefix}-{key}").into())
    }

    impl Desktop {
        /// Runs `oast.check` and shows its result on the Collaborator page.
        fn check_oast(&mut self, window: &mut Window, cx: &mut Context<Self>) {
            if self.settings.oast_check_task.is_some() {
                return;
            }
            self.settings.oast_check = None;
            self.settings.oast_check_error = None;
            self.settings.oast_check_task = Some(shared::request(
                window,
                cx,
                true,
                "oast.check",
                json!({}),
                |app: &mut Self, result: Result<Value, String>, _, cx| {
                    app.settings.oast_check_task = None;
                    match result {
                        Ok(v) => app.settings.oast_check = Some(v),
                        Err(e) => app.settings.oast_check_error = Some(e),
                    }
                    cx.notify();
                },
            ));
            cx.notify();
        }

        /// The last `oast.check` result, readably.
        fn oast_check_panel(&self, cx: &Context<Self>) -> Option<Div> {
            let t = cx.theme();
            let s = &self.settings;
            if s.oast_check_task.is_some() {
                return Some(
                    div()
                        .px_3()
                        .py_2()
                        .child(widgets::label("Checking server…", cx)),
                );
            }
            if let Some(e) = &s.oast_check_error {
                return Some(
                    div()
                        .px_3()
                        .py_2()
                        .child(widgets::banner(e.clone(), t.danger).mx_0()),
                );
            }
            let v = s.oast_check.as_ref()?;
            let problems: Vec<String> = v["problems"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            let mut panel = v_flex().flex_none().gap_1().px_3().py_2();
            if problems.is_empty() {
                panel = panel
                    .child(widgets::banner("Server check passed.".to_owned(), t.success).mx_0());
            } else {
                for p in problems {
                    panel = panel.child(widgets::banner(p, t.warning).mx_0());
                }
            }
            if let (Some(c), Some(n)) = (
                v["lengths"]["correlation"].as_u64(),
                v["lengths"]["nonce"].as_u64(),
            ) {
                panel = panel.child(widgets::label(
                    format!("Id lengths: {c} correlation + {n} nonce"),
                    cx,
                ));
            }
            let yes_no = |b: &Value| {
                if b.as_bool() == Some(true) {
                    "yes"
                } else {
                    "no"
                }
            };
            panel = panel.child(widgets::label(
                format!(
                    "Dynamic answers: {} · wildcard: {}",
                    yes_no(&v["dynamic_response"]),
                    yes_no(&v["wildcard"])
                ),
                cx,
            ));
            if let Some(caps) = v["capabilities"].as_object() {
                panel = panel.child(widgets::label(
                    format!(
                        "File hosting: {} (max {} bytes, {} files) · FTP: {}",
                        if caps.get("upload").and_then(Value::as_bool) == Some(true) {
                            "yes"
                        } else {
                            "no"
                        },
                        caps.get("upload-max-file-size")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        caps.get("upload-max-files")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        if caps.get("ftp").and_then(Value::as_bool) == Some(true) {
                            "yes"
                        } else {
                            "no"
                        },
                    ),
                    cx,
                ));
            }
            for d in v["domains"].as_array().into_iter().flatten() {
                let domain = d["domain"].as_str().unwrap_or_default();
                let http = yes_no(&d["http"]);
                let dns = match d["dns"].as_bool() {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "not checked (proxy)",
                };
                panel = panel.child(widgets::label(
                    format!("Domain {domain}: HTTP hit {http}, DNS delegation {dns}"),
                    cx,
                ));
            }
            if let Some(listeners) = v["listeners"].as_array() {
                let list: Vec<String> = listeners
                    .iter()
                    .filter_map(|l| {
                        Some(format!(
                            "{} {}:{}",
                            l["name"].as_str()?,
                            if l["reachable"].as_bool() == Some(true) {
                                "ok"
                            } else {
                                "unreachable"
                            },
                            l["port"].as_u64()?
                        ))
                    })
                    .collect();
                panel = panel.child(widgets::label(
                    format!("Listeners: {}", list.join(" · ")),
                    cx,
                ));
            }
            Some(panel)
        }

        /// Queue on the UI thread, before spawning: workers may start in a different order.
        /// Keep the current task until its reply has been applied, including any error.
        fn queue_config(
            &mut self,
            window: &mut Window,
            cx: &mut Context<Self>,
            action: impl FnOnce(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        ) {
            if self.settings.config_task.is_some() {
                self.settings.config_queue.push_back(Box::new(action));
            } else {
                action(self, window, cx);
            }
        }

        fn finish_config(&mut self, ok: bool, window: &mut Window, cx: &mut Context<Self>) {
            self.settings.config_task = None;
            if !ok {
                self.settings.config_queue.clear();
                self.settings.after_saves = None;
                return;
            }
            // A field may already match the preceding reply and need no request.
            while self.settings.config_task.is_none()
                && let Some(next) = self.settings.config_queue.pop_front()
            {
                next(self, window, cx);
            }
            if self.settings.config_task.is_none()
                && let Some(layer) = self.settings.after_saves.take()
            {
                self.set_layer(layer, window, cx);
            }
        }

        pub(in super::super) fn load_config(
            &mut self,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            self.queue_config(window, cx, Self::read_config);
        }

        fn read_config(&mut self, window: &mut Window, cx: &mut Context<Self>) {
            if cx.global::<Shared>().api.is_none() {
                let s = &mut self.settings;
                s.config_error =
                    Some("Open a project: Kage settings are read and saved by its daemon.".into());
                return;
            }
            self.settings.config_task = Some(shared::request(
                window,
                cx,
                false,
                "config.show",
                json!({}),
                |app: &mut Self, result: Result<KageConfig, String>, window, cx| {
                    let ok = result.is_ok();
                    match result {
                        Ok(cfg) => {
                            app.set_config(cfg, Refill::KeepEdits { submitted: None }, window, cx)
                        }
                        Err(e) => app.settings.config_error = Some(e),
                    }
                    app.finish_config(ok, window, cx);
                    cx.notify();
                },
            ));
        }

        /// Shows `cfg` in every field and list of the layer, except edits [`Refill`] keeps.
        fn set_config(
            &mut self,
            cfg: KageConfig,
            refill: Refill,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let s = &mut self.settings;
            s.config_error = None;
            let layer = s.layer;
            let old = |key: &str| s.config.as_ref().and_then(|cfg| cfg.shown(layer, key));
            for (key, input) in &s.fields {
                let current = input.read(cx).value();
                if !refill.keep(key, &current, || scalar_text(old(key))) {
                    let shown = scalar_text(cfg.shown(layer, key));
                    if *current != shown {
                        fill(input, shown, window, cx);
                    }
                }
            }
            for (key, editor) in &s.lists {
                let current = editor.read(cx).value();
                if !refill.keep(key, &current, || list_text(key, old(key))) {
                    s.list_errors.remove(key);
                    let shown = list_text(key, cfg.shown(layer, key));
                    if *current != shown {
                        editor.update(cx, |e, cx| e.set_value(shown, window, cx));
                    }
                }
            }
            if refill == Refill::All {
                s.structured.reset_ui();
            }
            s.structured.sync(&cfg, layer);
            s.config = Some(cfg);
            cx.notify();
        }

        /// Shows `layer`. Fields and lists with unapplied text are saved to the old layer first,
        /// and the layer switches once they are; a list that does not parse keeps the old
        /// layer shown, with its error and its page.
        fn set_layer(&mut self, layer: Layer, window: &mut Window, cx: &mut Context<Self>) {
            // A reply in flight belongs to the layer shown.
            if self.settings.config_task.is_some() {
                return;
            }
            let Some(cfg) = self.settings.config.clone() else {
                self.settings.layer = layer;
                return;
            };
            let s = &self.settings;
            let old = s.layer;
            let mut saves = Vec::new();
            for (key, input) in &s.fields {
                let text = input.read(cx).value();
                if *text != scalar_text(cfg.shown(old, key))
                    && let Some(save) = self.field_save(key, &text, false)
                {
                    saves.push((*key, save));
                }
            }
            let mut errors = Vec::new();
            for (key, editor) in &s.lists {
                let text = editor.read(cx).value();
                if *text == list_text(key, cfg.shown(old, key)) {
                    continue;
                }
                match parse_list(key, &text) {
                    Ok(value) => saves.push((*key, Some(value))),
                    Err(e) => errors.push((*key, e)),
                }
            }
            if let Some((key, e)) = errors.first() {
                self.settings.page = page_of(key);
                self.wireguard_page_changed(window, cx);
                self.settings.project.recording = None;
                self.settings.config_error =
                    Some(format!("{key}: {e} — fix it before switching layer"));
                self.settings.list_errors.extend(errors);
                cx.notify();
                return;
            }
            if !saves.is_empty() {
                self.settings.after_saves = Some(layer);
                for (key, value) in saves {
                    self.config_call(key, value, window, cx);
                }
                return;
            }
            self.settings.layer = layer;
            self.set_config(cfg, Refill::All, window, cx);
        }

        /// `config.set` (with `value`) or `config.unset` of `key` in the selected layer; the reply
        /// is shown.
        fn config_call(
            &mut self,
            key: &'static str,
            value: Option<Value>,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let s = &self.settings;
            let submitted = s
                .fields
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, i)| i.read(cx).value())
                .or_else(|| {
                    s.lists
                        .iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, i)| i.read(cx).value())
                })
                .map(|text| (key, text));
            self.queue_config(window, cx, move |app, window, cx| {
                let refill = Refill::KeepEdits { submitted };
                app.write_config(key, value, refill, window, cx);
            });
        }

        fn write_config(
            &mut self,
            key: &'static str,
            value: Option<Value>,
            refill: Refill,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let layer = key_layer(self.settings.layer, key).as_str();
            let (f, args) = match value {
                Some(value) => (
                    "config.set",
                    json!({"key": key, "value": value, "layer": layer}),
                ),
                None => ("config.unset", json!({"key": key, "layer": layer})),
            };
            self.settings.config_error = None;
            self.settings.config_task = Some(shared::request(
                window,
                cx,
                true,
                f,
                args,
                move |app: &mut Self, result: Result<KageConfig, String>, window, cx| {
                    let ok = result.is_ok();
                    if key == "proxy.capture" || key.starts_with("scan.") {
                        app.load_live_cfg(window, cx);
                    }
                    match result {
                        Ok(cfg) => app.set_config(cfg, refill, window, cx),
                        Err(e) => app.settings.config_error = Some(e),
                    }
                    app.finish_config(ok, window, cx);
                },
            ));
            cx.notify();
        }

        /// Saves a text field when it differs from what the layer shows; emptied, the
        /// layer's value is removed.
        pub(in super::super) fn commit_field(
            &mut self,
            key: &'static str,
            direct: bool,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let Some((_, input)) = self.settings.fields.iter().find(|(k, _)| *k == key) else {
                return;
            };
            let text = input.read(cx).value();
            // Tabbing through an untouched field during config.show must not write the
            // old value back if the reply has just replaced it. A deliberate change back
            // to the old value, on the other hand, stays in the input (see Refill).
            let untouched = (self.settings.config_task.is_some()
                && *text == scalar_text(self.shown(key)))
            .then(|| input.clone());
            // Compare against the preceding reply, not against the value before that save.
            self.queue_config(window, cx, move |app, window, cx| {
                if untouched.is_some_and(|input| input.read(cx).value() != text) {
                    return;
                }
                if let Some(value) = app.field_save(key, &text, direct) {
                    let refill = Refill::KeepEdits {
                        submitted: Some((key, text)),
                    };
                    app.write_config(key, value, refill, window, cx);
                }
            });
        }

        /// What saving text field `key` sends ([`Self::config_call`]'s `value`); `None` when
        /// it shows the layer's value.
        fn field_save(&self, key: &str, text: &str, direct: bool) -> Option<Option<Value>> {
            let s = &self.settings;
            let cfg = s.config.as_ref()?;
            if key == "net.upstream" && (direct || text.trim().eq_ignore_ascii_case("direct")) {
                return plan_direct_save(cfg, s.layer);
            }
            plan_field_save(cfg, s.layer, key, text)
        }

        fn commit_list(&mut self, key: &'static str, window: &mut Window, cx: &mut Context<Self>) {
            let Some((_, editor)) = self.settings.lists.iter().find(|(k, _)| *k == key) else {
                return;
            };
            match parse_list(key, &editor.read(cx).value()) {
                Ok(value) => {
                    self.settings.list_errors.remove(key);
                    self.config_call(key, Some(json!(value)), window, cx);
                }
                Err(e) => {
                    self.settings.list_errors.insert(key, e);
                    cx.notify();
                }
            }
        }

        fn revert_list(&mut self, key: &'static str, window: &mut Window, cx: &mut Context<Self>) {
            let s = &mut self.settings;
            s.list_errors.remove(key);
            if let (Some(cfg), Some((_, editor))) =
                (&s.config, s.lists.iter().find(|(k, _)| *k == key))
            {
                let text = list_text(key, cfg.shown(s.layer, key));
                editor.update(cx, |e, cx| e.set_value(text, window, cx));
            }
            cx.notify();
        }

        /// Runs `work`, which saves an edit of `section` and returns `config.show`, then shows
        /// the reply; `close_form` also closes the section's form.
        fn structured_call<F, Fut>(
            &mut self,
            section: StructuredSection,
            close_form: bool,
            work: F,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) where
            F: FnOnce(live::Api) -> Fut + 'static,
            Fut: Future<Output = Result<KageConfig, String>> + Send + 'static,
        {
            if self.settings.config_task.is_some() {
                self.queue_config(window, cx, move |app, w, cx| {
                    app.structured_call(section, close_form, work, w, cx)
                });
                return;
            }
            self.settings.structured.set_error(section, None);
            self.settings.config_task = Some(shared::spawn(
                window,
                cx,
                work,
                move |app: &mut Self, result: Result<KageConfig, String>, window, cx| {
                    let ok = result.is_ok();
                    match result {
                        Ok(cfg) => {
                            app.set_config(cfg, Refill::KeepEdits { submitted: None }, window, cx);
                            if close_form {
                                app.settings.structured.close_section(section);
                            } else {
                                app.settings.structured.clear_confirm(section);
                            }
                        }
                        Err(e) => app.settings.structured.set_error(section, Some(e)),
                    }
                    app.finish_config(ok, window, cx);
                    cx.notify();
                },
            ));
            cx.notify();
        }

        /// Applies `op` to the list `section` edits, read again from kaged, and saves it whole.
        #[allow(clippy::too_many_arguments)]
        fn save_list<T: PartialEq + Send + 'static>(
            &mut self,
            section: StructuredSection,
            op: ListOp<T>,
            read: fn(Option<&Value>) -> Vec<T>,
            write: fn(&[T]) -> Value,
            close_form: bool,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let (key, layer) = (section.key(), self.settings.layer);
            let work = move |mut api: live::Api| async move {
                let cfg: KageConfig = live::call(&mut api, true, "config.show", json!({})).await?;
                let mut rows = read(cfg.shown(layer, key));
                op.apply(&mut rows);
                let args = json!({"key": key, "layer": layer.as_str(), "value": write(&rows)});
                live::call(&mut api, false, "config.set", args).await
            };
            self.structured_call(section, close_form, work, window, cx);
        }

        fn edit_routes(
            &mut self,
            op: ListOp<RouteEntry>,
            close_form: bool,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            self.save_list(
                StructuredSection::Routes,
                op,
                routes_from_value,
                routes_to_value,
                close_form,
                window,
                cx,
            );
        }

        fn edit_dns(
            &mut self,
            op: ListOp<DnsOverrideEntry>,
            close_form: bool,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            self.save_list(
                StructuredSection::Dns,
                op,
                dns_from_value,
                dns_to_value,
                close_form,
                window,
                cx,
            );
        }

        fn save_pool(&mut self, window: &mut Window, cx: &mut Context<Self>) {
            let draft = self.settings.structured.read_pool_draft(cx);
            let entry = match parse_pool_draft(&draft) {
                Ok(entry) => entry,
                Err(e) => {
                    self.settings.structured.pool_error = Some(e);
                    cx.notify();
                    return;
                }
            };
            let layer = self.settings.layer;
            let work = move |mut api: live::Api| async move {
                if layer == Layer::Project {
                    live::call::<Value>(&mut api, false, "pool.set", pool_to_set_args(&entry))
                        .await?;
                    return live::call(&mut api, true, "config.show", json!({})).await;
                }
                // The global pools are saved whole: read again, to keep what others added.
                let cfg: KageConfig = live::call(&mut api, true, "config.show", json!({})).await?;
                let value = pools_map_with_entry(cfg.global.get("pools"), &entry);
                let args = json!({"key": "pools", "layer": "global", "value": value});
                live::call(&mut api, false, "config.set", args).await
            };
            self.structured_call(StructuredSection::Pools, true, work, window, cx);
        }

        /// Whether this project's file overrides the global pool `name`.
        fn overrides_global_pool(&self, name: &str) -> bool {
            self.settings.layer == Layer::Project
                && self
                    .settings
                    .config
                    .as_ref()
                    .is_some_and(|c| at(&c.global, &format!("pools.{name}")).is_some())
        }

        fn remove_pool(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
            let close_form = self.settings.structured.pool_editing.as_ref() == Some(&name);
            let layer = self.settings.layer;
            // `pool.rm` refuses a pool the global file sets too: unset, that one applies again.
            let unset = layer == Layer::Global || self.overrides_global_pool(&name);
            let work = move |mut api: live::Api| async move {
                if unset {
                    let args = json!({"key": format!("pools.{name}"), "layer": layer.as_str()});
                    return live::call(&mut api, false, "config.unset", args).await;
                }
                live::call::<Value>(&mut api, false, "pool.rm", json!({"name": name})).await?;
                live::call(&mut api, true, "config.show", json!({})).await
            };
            self.structured_call(StructuredSection::Pools, close_form, work, window, cx);
        }

        fn save_route(&mut self, window: &mut Window, cx: &mut Context<Self>) {
            let sf = &self.settings.structured;
            let entry = match parse_route_draft(
                &sf.route_host.read(cx).value(),
                &sf.route_proxy.read(cx).value(),
            ) {
                Ok(entry) => entry,
                Err(e) => {
                    self.settings.structured.route_error = Some(e);
                    cx.notify();
                    return;
                }
            };
            let op = match sf
                .route_editing
                .and_then(|ix| Some((ix, sf.routes.get(ix)?)))
            {
                Some((ix, old)) => ListOp::Replace {
                    ix,
                    old: old.clone(),
                    new: entry,
                },
                None => ListOp::Add(entry),
            };
            self.edit_routes(op, true, window, cx);
        }

        fn move_route(
            &mut self,
            from: usize,
            to: usize,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let rows = &self.settings.structured.routes;
            let (Some(row), Some(past)) = (rows.get(from).cloned(), rows.get(to).cloned()) else {
                return;
            };
            let op = ListOp::Move {
                from,
                row,
                to,
                past,
            };
            self.edit_routes(op, false, window, cx);
        }

        fn remove_route(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
            let sf = &mut self.settings.structured;
            let Some(old) = sf.routes.get(ix).cloned() else {
                sf.route_confirm_rm = None;
                cx.notify();
                return;
            };
            let close_form = sf.route_editing == Some(ix);
            self.edit_routes(ListOp::Remove { ix, old }, close_form, window, cx);
        }

        fn save_dns_override(&mut self, window: &mut Window, cx: &mut Context<Self>) {
            let sf = &self.settings.structured;
            let entry =
                match parse_dns_draft(&sf.dns_name.read(cx).value(), &sf.dns_ip.read(cx).value()) {
                    Ok(entry) => entry,
                    Err(e) => {
                        self.settings.structured.dns_error = Some(e);
                        cx.notify();
                        return;
                    }
                };
            let op = match sf.dns_editing.and_then(|ix| Some((ix, sf.dns.get(ix)?))) {
                Some((ix, old)) => ListOp::Replace {
                    ix,
                    old: old.clone(),
                    new: entry,
                },
                None => ListOp::Add(entry),
            };
            self.edit_dns(op, true, window, cx);
        }

        fn move_dns_override(
            &mut self,
            from: usize,
            to: usize,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let rows = &self.settings.structured.dns;
            let (Some(row), Some(past)) = (rows.get(from).cloned(), rows.get(to).cloned()) else {
                return;
            };
            let op = ListOp::Move {
                from,
                row,
                to,
                past,
            };
            self.edit_dns(op, false, window, cx);
        }

        fn remove_dns_override(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
            let sf = &mut self.settings.structured;
            let Some(old) = sf.dns.get(ix).cloned() else {
                sf.dns_confirm_rm = None;
                cx.notify();
                return;
            };
            let close_form = sf.dns_editing == Some(ix);
            self.edit_dns(ListOp::Remove { ix, old }, close_form, window, cx);
        }

        fn pools_section(&self, cx: &Context<Self>) -> Div {
            let t = cx.theme();
            let sf = &self.settings.structured;
            let cfg = self.settings.config.as_ref();
            let ready = cfg.is_some();
            let busy = self.settings.config_task.is_some();
            let header_btn = self
                .button("pool-add", "Add pool…")
                .disabled(!ready || sf.pool_open)
                .on_click(cx.listener(|app, _, w, cx| {
                    app.settings.structured.apply_pool_draft(
                        pool_draft_from_entry(&PoolEntry::default()),
                        w,
                        cx,
                    );
                    let sf = &mut app.settings.structured;
                    sf.pool_editing = None;
                    sf.pool_open = true;
                    sf.pool_confirm_rm = None;
                    sf.pool_error = None;
                    cx.notify();
                }));
            let header = h_flex()
                .min_h(px(28.))
                .gap_2()
                .border_b_1()
                .border_color(t.border)
                .typeset(CAPTION)
                .text_color(t.muted_foreground)
                .child(div().flex_1().min_w(px(72.)).child("Name"))
                .child(div().w(px(52.)).flex_none().child("Conc."))
                .child(div().w(px(60.)).flex_none().child("Delay"))
                .child(div().w(px(56.)).flex_none().child("Jitter"))
                .child(div().w(px(60.)).flex_none().child("Back-off"))
                .child(div().w(px(76.)).flex_none().child("Statuses"))
                .child(div().w(px(56.)).flex_none().child("Max (s)"))
                .child(self.row_actions(0));
            let rows = sf.pools.iter().map(|pool| {
                let edit_pool = pool.clone();
                let rm_name = pool.name.clone();
                let is_default = pool.name == "default";
                let inherited_only = self.settings.layer == Layer::Project
                    && cfg.is_some_and(|c| {
                        let key = format!("pools.{}", pool.name);
                        at(&c.project, &key).is_none() && at(&c.global, &key).is_some()
                    });
                let rm_tip = if is_default {
                    "The default pool cannot be removed; edit it instead."
                } else if inherited_only {
                    "Defined in Global (all projects); switch to Global to remove it."
                } else {
                    "Remove this resource pool"
                };
                let statuses = if pool.backoff_on.is_empty() {
                    "—".to_owned()
                } else {
                    pool.backoff_on
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                h_flex()
                    .min_h(px(28.))
                    .gap_2()
                    .border_b_1()
                    .border_color(t.border)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(72.))
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(pool.name.clone()),
                    )
                    .child(
                        div()
                            .w(px(52.))
                            .flex_none()
                            .child(pool.max_concurrent.to_string()),
                    )
                    .child(
                        div()
                            .w(px(60.))
                            .flex_none()
                            .child(format!("{} ms", pool.delay_ms)),
                    )
                    .child(
                        div()
                            .w(px(56.))
                            .flex_none()
                            .child(format!("{} ms", pool.jitter_ms)),
                    )
                    .child(div().w(px(60.)).flex_none().child(if pool.backoff {
                        "On"
                    } else {
                        "Off"
                    }))
                    .child(
                        div()
                            .w(px(76.))
                            .flex_none()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(statuses),
                    )
                    .child(
                        div()
                            .w(px(56.))
                            .flex_none()
                            .child(format!("{} s", pool.max_backoff_secs)),
                    )
                    .child(
                        self.row_actions(0)
                            .child(
                                self.button(
                                    ElementId::Name(format!("pool-edit-{}", pool.name).into()),
                                    "Edit",
                                )
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(
                                    move |app, _, w, cx| {
                                        let draft = pool_draft_from_entry(&edit_pool);
                                        let name = edit_pool.name.clone();
                                        app.settings.structured.apply_pool_draft(draft, w, cx);
                                        let sf = &mut app.settings.structured;
                                        sf.pool_editing = Some(name);
                                        sf.pool_open = true;
                                        sf.pool_confirm_rm = None;
                                        sf.pool_error = None;
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                self.button(
                                    ElementId::Name(format!("pool-rm-{}", pool.name).into()),
                                    "Remove",
                                )
                                .ghost()
                                .danger()
                                .disabled(busy || is_default || inherited_only)
                                .tooltip(rm_tip)
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.settings.structured.pool_confirm_rm =
                                            Some(rm_name.clone());
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
            });
            let confirm = sf.pool_confirm_rm.clone().map(|name| {
                let rm = name.clone();
                let note = if self.settings.layer == Layer::Global {
                    "Projects without a pool of this name can no longer use it; running jobs keep it until they finish."
                } else if self.overrides_global_pool(&name) {
                    "The global pool of this name applies again."
                } else {
                    "A pool that running jobs use can be removed once they finish."
                };
                identity::confirm_box(
                    format!("Remove pool \u{201c}{name}\u{201d}?"),
                    note,
                    self.button("pool-rm-cancel", "Cancel")
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.settings.structured.pool_confirm_rm = None;
                            cx.notify();
                        })),
                    self.button("pool-rm-confirm", "Remove")
                        .danger()
                        .disabled(busy)
                        .on_click(
                            cx.listener(move |app, _, w, cx| app.remove_pool(rm.clone(), w, cx)),
                        ),
                    cx,
                )
            });
            let is_editing = sf.pool_editing.is_some();
            let view = cx.weak_entity();
            let form_row = |label: &'static str, control: AnyElement| {
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .w(px(140.))
                            .flex_none()
                            .child(widgets::label(label, cx)),
                    )
                    .child(div().flex_1().min_w_0().child(control))
            };
            let form =
                v_flex()
                    .gap_2()
                    .p_3()
                    .rounded(t.radius)
                    .border_1()
                    .border_color(t.border)
                    .child(form_row(
                        "Name",
                        self.input(&sf.pool_name, "Pool name")
                            .disabled(is_editing)
                            .into_any_element(),
                    ))
                    .child(
                        h_flex()
                            .gap_3()
                            .child(
                                h_flex()
                                    .flex_1()
                                    .gap_2()
                                    .child(
                                        div()
                                            .w(px(140.))
                                            .flex_none()
                                            .child(widgets::label("Max concurrent", cx)),
                                    )
                                    .child(div().flex_1().child(
                                        self.input(&sf.pool_max_concurrent, "Max concurrent"),
                                    )),
                            )
                            .child(
                                h_flex()
                                    .flex_1()
                                    .gap_2()
                                    .child(widgets::label("Delay (ms)", cx))
                                    .child(
                                        div()
                                            .flex_1()
                                            .child(self.input(&sf.pool_delay_ms, "Delay (ms)")),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_3()
                            .child(
                                h_flex()
                                    .flex_1()
                                    .gap_2()
                                    .child(
                                        div()
                                            .w(px(140.))
                                            .flex_none()
                                            .child(widgets::label("Jitter (ms)", cx)),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .child(self.input(&sf.pool_jitter_ms, "Jitter (ms)")),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .flex_1()
                                    .gap_2()
                                    .child(widgets::label("Max back-off (s)", cx))
                                    .child(div().flex_1().child(
                                        self.input(&sf.pool_max_backoff, "Max back-off (s)"),
                                    )),
                            ),
                    )
                    .child(form_row(
                        "Back-off",
                        h_flex()
                            .gap_2()
                            .child(
                                Switch::new("pool-backoff")
                                    .checked(sf.pool_backoff)
                                    .on_click(move |checked: &bool, _, cx| {
                                        let on = *checked;
                                        let _ = view.update(cx, |app, cx| {
                                            app.settings.structured.pool_backoff = on;
                                            cx.notify();
                                        });
                                    }),
                            )
                            .child(widgets::label("Back off on matching HTTP statuses", cx))
                            .into_any_element(),
                    ))
                    .child(form_row(
                        "Back-off statuses",
                        self.input(&sf.pool_backoff_on, "Back-off statuses")
                            .into_any_element(),
                    ))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1())
                            .child(self.button("pool-cancel", "Cancel").ghost().on_click(
                                cx.listener(|app, _, _, cx| {
                                    app.settings
                                        .structured
                                        .close_section(StructuredSection::Pools);
                                    cx.notify();
                                }),
                            ))
                            .child(
                                self.button(
                                    "pool-save",
                                    if is_editing { "Save" } else { "Add pool" },
                                )
                                .primary()
                                .disabled(busy)
                                .loading(busy)
                                .on_click(cx.listener(|app, _, w, cx| app.save_pool(w, cx))),
                            ),
                    );
            self.kage_row(
                "pools",
                "Resource pools",
                h_flex().child(header_btn).into_any_element(),
                Some("Shared concurrency, start spacing, and 429/503 back-off limits. 'default' always exists.".into()),
                cx,
            )
            .gap_1()
            .mb_2()
            .child(header)
            .children(rows)
            .when(sf.pools.is_empty() && ready, |el| {
                el.child(widgets::label("No resource pools configured.", cx))
            })
            .when_some(confirm, |el, box_| el.child(box_))
            .when(sf.pool_open, |el| el.child(form))
            .when_some(sf.pool_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
        }

        fn routes_section(&self, cx: &Context<Self>) -> Div {
            let t = cx.theme();
            let sf = &self.settings.structured;
            let ready = self.settings.config.is_some();
            let busy = self.settings.config_task.is_some();
            let count = sf.routes.len();
            let header_btn = self
                .button("route-add", "Add route…")
                .disabled(!ready || sf.route_open)
                .on_click(cx.listener(|app, _, w, cx| {
                    let sf = &mut app.settings.structured;
                    fill(&sf.route_host, "", w, cx);
                    fill(&sf.route_proxy, "", w, cx);
                    sf.route_editing = None;
                    sf.route_open = true;
                    sf.route_confirm_rm = None;
                    sf.route_error = None;
                    cx.notify();
                }));
            let header = h_flex()
                .min_h(px(28.))
                .gap_2()
                .border_b_1()
                .border_color(t.border)
                .typeset(CAPTION)
                .text_color(t.muted_foreground)
                .child(div().flex_1().min_w(px(120.)).child("Host rule"))
                .child(div().flex_1().min_w(px(160.)).child("Goes through"))
                .child(self.row_actions(2));
            let rows = sf.routes.iter().enumerate().map(|(ix, route)| {
                let edit_route = route.clone();
                let to =
                    UpstreamLabel::new(&Upstream::parse(&route.proxy), self.settings.wg.tunnels());
                let key_tag = format!("{ix}-{}", route.host);
                h_flex()
                    .min_h(px(28.))
                    .gap_2()
                    .border_b_1()
                    .border_color(t.border)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(120.))
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(route.host.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(160.))
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .when(to.broken, |el| el.text_color(t.danger))
                            .child(to.text),
                    )
                    .child(
                        self.row_actions(2)
                            .child(
                                Button::new(ElementId::Name(format!("route-up-{key_tag}").into()))
                                    .ghost()
                                    .small()
                                    .icon(IconName::ArrowUp)
                                    .tooltip("Move up")
                                    .accessibility_label(format!("Move route {} up", route.host))
                                    .disabled(busy || ix == 0)
                                    .on_click(cx.listener(move |app, _, w, cx| {
                                        app.move_route(ix, ix.saturating_sub(1), w, cx)
                                    })),
                            )
                            .child(
                                Button::new(ElementId::Name(
                                    format!("route-down-{key_tag}").into(),
                                ))
                                .ghost()
                                .small()
                                .icon(IconName::ArrowDown)
                                .tooltip("Move down")
                                .accessibility_label(format!("Move route {} down", route.host))
                                .disabled(busy || ix + 1 == count)
                                .on_click(cx.listener(
                                    move |app, _, w, cx| app.move_route(ix, ix + 1, w, cx),
                                )),
                            )
                            .child(
                                self.button(
                                    ElementId::Name(format!("route-edit-{key_tag}").into()),
                                    "Edit",
                                )
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(
                                    move |app, _, w, cx| {
                                        let sf = &mut app.settings.structured;
                                        fill(&sf.route_host, edit_route.host.clone(), w, cx);
                                        fill(&sf.route_proxy, edit_route.proxy.clone(), w, cx);
                                        sf.route_editing = Some(ix);
                                        sf.route_open = true;
                                        sf.route_confirm_rm = None;
                                        sf.route_error = None;
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                self.button(
                                    ElementId::Name(format!("route-rm-{key_tag}").into()),
                                    "Remove",
                                )
                                .ghost()
                                .danger()
                                .disabled(busy)
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.settings.structured.route_confirm_rm = Some(ix);
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
            });
            let confirm = sf.route_confirm_rm.and_then(|ix| {
                let r = sf.routes.get(ix)?;
                Some(identity::confirm_box(
                    format!("Remove route for \u{201c}{}\u{201d}?", r.host),
                    "Matching hosts fall back to the next route or default upstream proxy.",
                    self.button("route-rm-cancel", "Cancel")
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.settings.structured.route_confirm_rm = None;
                            cx.notify();
                        })),
                    self.button("route-rm-confirm", "Remove")
                        .danger()
                        .disabled(busy)
                        .on_click(cx.listener(move |app, _, w, cx| app.remove_route(ix, w, cx))),
                    cx,
                ))
            });
            let is_editing = sf.route_editing.is_some();
            let form =
                v_flex()
                    .gap_2()
                    .p_3()
                    .rounded(t.radius)
                    .border_1()
                    .border_color(t.border)
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(120.))
                                    .flex_none()
                                    .child(widgets::label("Host rule", cx)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .child(self.input(&sf.route_host, "Host rule")),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(120.))
                                    .flex_none()
                                    .child(widgets::label("Upstream proxy", cx)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .child(self.input(&sf.route_proxy, "Upstream proxy")),
                            )
                            .child(self.upstream_picker(Place::Route, cx)),
                    )
                    .children(
                        self.tunnel_set(Place::Route, cx)
                            .map(|set| div().pl(px(128.)).child(set)),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1())
                            .child(self.button("route-cancel", "Cancel").ghost().on_click(
                                cx.listener(|app, _, _, cx| {
                                    app.settings
                                        .structured
                                        .close_section(StructuredSection::Routes);
                                    cx.notify();
                                }),
                            ))
                            .child(
                                self.button(
                                    "route-save",
                                    if is_editing { "Save" } else { "Add route" },
                                )
                                .primary()
                                .disabled(busy)
                                .loading(busy)
                                .on_click(cx.listener(|app, _, w, cx| app.save_route(w, cx))),
                            ),
                    );
            self.kage_row(
                "net.routes",
                "Routes by host",
                h_flex().child(header_btn).into_any_element(),
                Some("Per-host upstream proxy rules; first match wins.".into()),
                cx,
            )
            .gap_1()
            .mb_2()
            .child(header)
            .children(rows)
            .when(sf.routes.is_empty() && ready, |el| {
                el.child(widgets::label(
                    "No per-host routes. Requests use the upstream proxy above (or direct).",
                    cx,
                ))
            })
            .when_some(confirm, |el, box_| el.child(box_))
            .when(sf.route_open, |el| el.child(form))
            .when_some(sf.route_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
        }

        fn dns_overrides_section(&self, cx: &Context<Self>) -> Div {
            let t = cx.theme();
            let sf = &self.settings.structured;
            let ready = self.settings.config.is_some();
            let busy = self.settings.config_task.is_some();
            let count = sf.dns.len();
            let header_btn = self
                .button("dns-add", "Add override…")
                .disabled(!ready || sf.dns_open)
                .on_click(cx.listener(|app, _, w, cx| {
                    let sf = &mut app.settings.structured;
                    fill(&sf.dns_name, "", w, cx);
                    fill(&sf.dns_ip, "", w, cx);
                    sf.dns_editing = None;
                    sf.dns_open = true;
                    sf.dns_confirm_rm = None;
                    sf.dns_error = None;
                    cx.notify();
                }));
            let header = h_flex()
                .min_h(px(28.))
                .gap_2()
                .border_b_1()
                .border_color(t.border)
                .typeset(CAPTION)
                .text_color(t.muted_foreground)
                .child(div().flex_1().min_w(px(140.)).child("Name"))
                .child(div().w(px(160.)).flex_none().child("IP address"))
                .child(self.row_actions(2));
            let rows = sf.dns.iter().enumerate().map(|(ix, entry)| {
                let edit_entry = entry.clone();
                let key_tag = format!("{ix}-{}", entry.name);
                h_flex()
                    .min_h(px(28.))
                    .gap_2()
                    .border_b_1()
                    .border_color(t.border)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(140.))
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(entry.name.clone()),
                    )
                    .child(
                        div()
                            .w(px(160.))
                            .flex_none()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(entry.ip.clone()),
                    )
                    .child(
                        self.row_actions(2)
                            .child(
                                Button::new(ElementId::Name(format!("dns-up-{key_tag}").into()))
                                    .ghost()
                                    .small()
                                    .icon(IconName::ArrowUp)
                                    .tooltip("Move up")
                                    .accessibility_label(format!(
                                        "Move DNS override {} up",
                                        entry.name
                                    ))
                                    .disabled(busy || ix == 0)
                                    .on_click(cx.listener(move |app, _, w, cx| {
                                        app.move_dns_override(ix, ix.saturating_sub(1), w, cx)
                                    })),
                            )
                            .child(
                                Button::new(ElementId::Name(format!("dns-down-{key_tag}").into()))
                                    .ghost()
                                    .small()
                                    .icon(IconName::ArrowDown)
                                    .tooltip("Move down")
                                    .accessibility_label(format!(
                                        "Move DNS override {} down",
                                        entry.name
                                    ))
                                    .disabled(busy || ix + 1 == count)
                                    .on_click(cx.listener(move |app, _, w, cx| {
                                        app.move_dns_override(ix, ix + 1, w, cx)
                                    })),
                            )
                            .child(
                                self.button(
                                    ElementId::Name(format!("dns-edit-{key_tag}").into()),
                                    "Edit",
                                )
                                .ghost()
                                .disabled(busy)
                                .on_click(cx.listener(
                                    move |app, _, w, cx| {
                                        let sf = &mut app.settings.structured;
                                        fill(&sf.dns_name, edit_entry.name.clone(), w, cx);
                                        fill(&sf.dns_ip, edit_entry.ip.clone(), w, cx);
                                        sf.dns_editing = Some(ix);
                                        sf.dns_open = true;
                                        sf.dns_confirm_rm = None;
                                        sf.dns_error = None;
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                self.button(
                                    ElementId::Name(format!("dns-rm-{key_tag}").into()),
                                    "Remove",
                                )
                                .ghost()
                                .danger()
                                .disabled(busy)
                                .on_click(cx.listener(
                                    move |app, _, _, cx| {
                                        app.settings.structured.dns_confirm_rm = Some(ix);
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
            });
            let confirm = sf.dns_confirm_rm.and_then(|ix| {
                let d = sf.dns.get(ix)?;
                Some(identity::confirm_box(
                    format!("Remove DNS override for \u{201c}{}\u{201d}?", d.name),
                    "Matching names will be forwarded to the DNS listener's upstream resolver.",
                    self.button("dns-rm-cancel", "Cancel").on_click(cx.listener(
                        |app, _, _, cx| {
                            app.settings.structured.dns_confirm_rm = None;
                            cx.notify();
                        },
                    )),
                    self.button("dns-rm-confirm", "Remove")
                        .danger()
                        .disabled(busy)
                        .on_click(
                            cx.listener(move |app, _, w, cx| app.remove_dns_override(ix, w, cx)),
                        ),
                    cx,
                ))
            });
            let is_editing = sf.dns_editing.is_some();
            let form = v_flex()
                .gap_2()
                .p_3()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .w(px(120.))
                                .flex_none()
                                .child(widgets::label("Name", cx)),
                        )
                        .child(div().flex_1().child(self.input(&sf.dns_name, "DNS name"))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .w(px(120.))
                                .flex_none()
                                .child(widgets::label("IP address", cx)),
                        )
                        .child(div().flex_1().child(self.input(&sf.dns_ip, "IP address"))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1())
                        .child(
                            self.button("dns-cancel", "Cancel")
                                .ghost()
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.settings
                                        .structured
                                        .close_section(StructuredSection::Dns);
                                    cx.notify();
                                })),
                        )
                        .child(
                            self.button(
                                "dns-save",
                                if is_editing { "Save" } else { "Add override" },
                            )
                            .primary()
                            .disabled(busy)
                            .loading(busy)
                            .on_click(cx.listener(|app, _, w, cx| app.save_dns_override(w, cx))),
                        ),
                );
            self.kage_row(
                "net.dns_overrides",
                "DNS overrides",
                h_flex().child(header_btn).into_any_element(),
                Some("DNS mode (a dns listener) answers these names itself; first match wins.".into()),
                cx,
            )
            .gap_1()
            .mb_2()
            .child(header)
            .children(rows)
            .when(sf.dns.is_empty() && ready, |el| {
                el.child(widgets::label(
                    "No DNS overrides. A dns listener forwards every name to its upstream resolver.",
                    cx,
                ))
            })
            .when_some(confirm, |el, box_| el.child(box_))
            .when(sf.dns_open, |el| el.child(form))
            .when_some(sf.dns_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
        }

        fn shown(&self, key: &str) -> Option<&Value> {
            self.settings
                .config
                .as_ref()
                .and_then(|c| c.shown(self.settings.layer, key))
        }

        fn source_badge(&self, key: &'static str, cx: &Context<Self>) -> AnyElement {
            let Some(cfg) = &self.settings.config else {
                return div().into_any_element();
            };
            let t = cx.theme();
            let source = cfg.source(self.settings.layer, key);
            let (text, color) = match source {
                Source::Default => ("Default", t.muted_foreground),
                Source::Global => ("Global", t.info),
                Source::Project => ("Project", t.primary),
                Source::Env => ("Env", t.warning),
            };
            div()
                .id(id("source", key))
                .flex_none()
                .px_2()
                .rounded_full()
                .typeset(CAPTION)
                .text_color(color)
                .bg(if source == Source::Default {
                    t.secondary
                } else {
                    color.alpha(0.15)
                })
                .child(text)
                .when(source == Source::Env, |d| {
                    d.tooltip(|w, cx| {
                        Tooltip::new("Set by the environment; the file value is ignored")
                            .build(w, cx)
                    })
                })
                .into_any_element()
        }

        /// Label, control, source badge and Reset (when the layer sets `key`); the caption behind an
        /// info icon.
        fn kage_row(
            &self,
            key: &'static str,
            label: &'static str,
            control: AnyElement,
            caption: Option<SharedString>,
            cx: &Context<Self>,
        ) -> Div {
            let layer = self.settings.layer;
            let set = self
                .settings
                .config
                .as_ref()
                .is_some_and(|c| c.is_set(layer, key));
            let which = if key_layer(layer, key) == Layer::Global {
                "Global"
            } else {
                "Project"
            };
            v_flex().flex_none().gap(px(2.)).child(
                h_flex()
                    .min_h(px(34.))
                    .gap_2()
                    .child(div().min_w(px(LABEL_W)).flex_none().child(
                        h_flex().gap_1().child(label).when_some(caption, |el, c| {
                            el.child(widgets::help_text(id("help", key), label, c))
                        }),
                    ))
                    .child(div().flex_1().min_w_0().child(control))
                    .child(self.source_badge(key, cx))
                    .child(div().w(px(56.)).flex_none().when(set, |d| {
                        d.child(
                            self.button(id("reset", key), "Reset")
                                .ghost()
                                .tooltip(format!("Remove this value from the {which} layer"))
                                .on_click(cx.listener(move |app, _, w, cx| {
                                    app.config_call(key, None, w, cx)
                                })),
                        )
                    })),
            )
        }

        fn text_row(
            &self,
            key: &'static str,
            label: &'static str,
            caption: Option<SharedString>,
            cx: &Context<Self>,
        ) -> Div {
            let control = self.text_input(key, label).into_any_element();
            self.kage_row(key, label, control, caption, cx)
        }

        fn text_input(&self, key: &str, label: &'static str) -> Div {
            let input = self.settings.fields.iter().find(|(k, _)| *k == key);
            div()
                .max_w(px(360.))
                .children(input.map(|(_, input)| self.input(input, label)))
        }

        /// "Upstream proxy": the field, its picker, and the state of the tunnels in use.
        fn upstream_row(&self, cx: &Context<Self>) -> Div {
            let t = cx.theme();
            let (key, label) = ("net.upstream", "Upstream proxy");
            let caption = match self.cli_upstream() {
                Some(u) => format!(
                    "Every host without a route. Empty: kaged's --upstream ({}).",
                    without_password(u)
                ),
                None => "Every host without a route. Empty: direct.".to_owned(),
            };
            let control = h_flex()
                .gap_2()
                .child(self.text_input(key, label).flex_1().min_w_0())
                .child(self.upstream_picker(Place::Upstream, cx));
            let saved = scalar_text(self.shown(key));
            let upstream = Upstream::parse(&saved);
            let in_use = matches!(upstream, Upstream::Tunnels { .. })
                .then(|| UpstreamLabel::new(&upstream, self.settings.wg.tunnels()));
            let field = self.settings.fields.iter().find(|(k, _)| *k == key);
            let typed = field.is_some_and(|(_, i)| i.read(cx).value().trim() != saved);
            let not_saved = self.settings.config_error.as_ref().filter(|_| typed);
            let below = || div().pl(px(LABEL_W + 8.));
            self.kage_row(
                key,
                label,
                control.into_any_element(),
                Some(caption.into()),
                cx,
            )
            .when_some(in_use, |el, to| {
                let color = if to.broken {
                    t.danger
                } else {
                    t.muted_foreground
                };
                el.child(below().typeset(CAPTION).text_color(color).child(to.text))
            })
            .children(
                self.tunnel_set(Place::Upstream, cx)
                    .map(|set| below().child(set)),
            )
            .when_some(not_saved, |el, e| {
                let text = format!("Not saved: {e}");
                el.child(below().child(widgets::banner(text, t.danger).mx_0()))
            })
        }

        fn switch_row(
            &self,
            key: &'static str,
            label: &'static str,
            caption: Option<SharedString>,
            cx: &Context<Self>,
        ) -> Div {
            let on = self.shown(key).and_then(Value::as_bool).unwrap_or(false);
            let view = cx.weak_entity();
            let control = Switch::new(id("switch", key))
                .checked(on)
                .disabled(self.settings.config.is_none())
                .on_click(move |checked: &bool, window, cx| {
                    let value = checked.to_string();
                    let _ = view.update(cx, |app, cx| {
                        app.config_call(key, Some(json!(value)), window, cx)
                    });
                })
                .into_any_element();
            self.kage_row(key, label, control, caption, cx)
        }

        /// A button for each `(value, name)` of a setting that takes one of them.
        fn choice_row(
            &self,
            key: &'static str,
            label: &'static str,
            values: &'static [(&'static str, &'static str)],
            caption: Option<SharedString>,
            cx: &Context<Self>,
        ) -> Div {
            let shown = scalar_text(self.shown(key));
            let control = h_flex()
                .gap_1()
                .children(values.iter().map(|&(v, name)| {
                    self.button(id(key, v), name)
                        .selected(shown == v)
                        .disabled(self.settings.config.is_none())
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.config_call(key, Some(json!(v)), w, cx)
                        }))
                }))
                .into_any_element();
            self.kage_row(key, label, control, caption, cx)
        }

        fn list_row(
            &self,
            key: &'static str,
            label: &'static str,
            caption: Option<SharedString>,
            cx: &Context<Self>,
        ) -> Div {
            let t = cx.theme();
            let Some((_, editor)) = self.settings.lists.iter().find(|(k, _)| *k == key) else {
                return div();
            };
            let error = self.settings.list_errors.get(key).cloned();
            let ready = self.settings.config.is_some();
            self.kage_row(key, label, div().into_any_element(), caption, cx)
                .child(
                    div()
                        .flex_none()
                        .h(px(96.))
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.border)
                        .bg(self.metrics.input_bg)
                        .overflow_hidden()
                        .child(
                            Editor::new(editor)
                                .bordered(false)
                                .aria_label(label)
                                .h(relative(1.)),
                        ),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .gap_2()
                        .mb_2()
                        .child(
                            self.button(id("apply", key), "Apply")
                                .disabled(!ready)
                                .on_click(
                                    cx.listener(move |app, _, w, cx| app.commit_list(key, w, cx)),
                                ),
                        )
                        .child(
                            self.button(id("revert", key), "Revert")
                                .ghost()
                                .disabled(!ready)
                                .on_click(
                                    cx.listener(move |app, _, w, cx| app.revert_list(key, w, cx)),
                                ),
                        )
                        .when_some(error, |el, e| el.child(div().text_color(t.danger).child(e))),
                )
        }

        /// Title, the layer switch, where the layer is saved, and the last error.
        fn kage_header(&self, title: &'static str, cx: &Context<Self>) -> Div {
            let t = cx.theme();
            let s = &self.settings;
            let layer = s.layer;
            let place = s.config.as_ref().map(|c| match layer {
                Layer::Global => format!(
                    "Saved in {}; every project's daemon reads it.",
                    c.paths
                        .global
                        .as_deref()
                        .unwrap_or("(no per-user directory)")
                ),
                Layer::Project => format!(
                    "Saved in {}; replaces the global value per key.",
                    c.paths.project
                ),
            });
            let layer_button = |label: &'static str, l: Layer| {
                self.button(label, label)
                    .selected(layer == l)
                    .on_click(cx.listener(move |app, _, w, cx| app.set_layer(l, w, cx)))
            };
            v_flex()
                .flex_none()
                .gap_2()
                .mb_2()
                .child(heading(title, cx))
                .child(
                    h_flex()
                        .gap_1()
                        .child(layer_button("Global (all projects)", Layer::Global))
                        .child(layer_button("This project", Layer::Project))
                        .when_some(place, |el, place| {
                            el.child(widgets::help_text(
                                "settings-place-help",
                                "Where settings are saved",
                                place,
                            ))
                        })
                        .when(s.config_task.is_some(), |el| {
                            el.child(widgets::label("Saving…", cx).ml_2())
                        }),
                )
                .when_some(s.config_error.clone(), |el, e| {
                    el.child(widgets::banner(e, t.danger).mx_0())
                })
        }

        pub(in super::super) fn kage_page(&self, page: Page, cx: &Context<Self>) -> Div {
            let caption = |s: &'static str| Some(SharedString::from(s));
            let (title, rows): (&'static str, Vec<Div>) = match page {
                Page::Proxy => {
                    let addr = self
                        .connection
                        .info
                        .as_ref()
                        .map(|i| i.proxy_addr.trim_start_matches("http://"))
                        .filter(|a| !a.is_empty());
                    let listen = h_flex()
                        .gap_2()
                        .child(
                            self.text_input("proxy.listen", "Listener address")
                                .flex_1()
                                .min_w_0(),
                        )
                        .when_some(addr, |el, a| {
                            el.child(widgets::label(format!("In use: {a}"), cx))
                        });
                    (
                        "Proxy listener",
                        vec![
                            self.kage_row(
                                "proxy.listen",
                                "Listener address",
                                listen.into_any_element(),
                                caption("Applies when kaged restarts; if the address is taken the daemon falls back to a free port."),
                                cx,
                            )
                            .child(
                                h_flex().pl(px(LABEL_W + 8.)).child(
                                    self.button("restart-kaged", "Restart kaged")
                                        .disabled(self.connection.info.is_none())
                                        .on_click(cx.listener(|app, _, w, cx| {
                                            app.daemon_op(HealthOp::Restart, false, w, cx)
                                        })),
                                ),
                            ),
                            self.switch_row(
                                "proxy.capture",
                                "Record traffic",
                                caption("Off, traffic still passes through the proxy, but nothing of it is stored."),
                                cx,
                            ),
                            self.switch_row(
                                "net.invisible",
                                "Invisible proxying",
                                caption("Accept requests that do not know about the proxy (Host header routing)."),
                                cx,
                            ),
                            self.list_row("net.passthrough", "TLS pass-through", caption("Never decrypted."), cx),
                            self.list_row(
                                "net.intercept_only",
                                "Decrypt only",
                                caption("When not empty, only these hosts are decrypted."),
                                cx,
                            ),
                            self.listeners_section(cx),
                        ],
                    )
                }
                Page::Connections => (
                        "Connections & TLS",
                        vec![
                            self.ca_section(cx),
                            self.switch_row("net.verify_upstream", "Verify upstream TLS", None, cx),
                            self.list_row("net.ca_certs", "Extra CA bundles", None, cx),
                            self.tunnels_section(cx),
                            self.upstream_row(cx),
                            self.routes_section(cx),
                            self.dns_overrides_section(cx),
                            self.switch_row(
                                "net.dns_strip_ech",
                                "Strip ECH in DNS mode",
                                caption("Removes the ech key from HTTPS/SVCB answers so clients send a plain ClientHello (the authority section is dropped)."),
                                cx,
                            ),
                            self.certs_section(cx),
                        ],
                ),
                Page::Pools => (
                    "Rate limits & pools",
                    vec![
                        self.text_row(
                            "pacer.rps",
                            "Requests per second",
                            caption("Per host; 0 = unpaced. Repeater, jobs and checks."),
                            cx,
                        ),
                        self.text_row(
                            "repeater.max_request_mib",
                            "Repeater request cap (MiB)",
                            caption("Largest request body Repeater sends; 1–512."),
                            cx,
                        ),
                        self.text_row(
                            "repeater.max_response_mib",
                            "Repeater response cap (MiB)",
                            caption("Larger response bodies are cut and marked truncated; 1–512."),
                            cx,
                        ),
                        self.pools_section(cx),
                    ],
                ),
                Page::Scanner => (
                    "Scanner",
                    vec![
                        self.switch_row(
                            "scan.passive",
                            "Passive scanning",
                            caption("Looks for issues in traffic as it is recorded. Off, new traffic waits until it is turned on again."),
                            cx,
                        ),
                        self.choice_row(
                            "scan.passive_scope",
                            "Passive scan covers",
                            &[("all", "All traffic"), ("in", "In-scope only")],
                            None,
                            cx,
                        ),
                        self.choice_row(
                            "scan.strength",
                            "Active-scan strength",
                            &[("low", "low"), ("medium", "medium"), ("high", "high")],
                            None,
                            cx,
                        ),
                        self.choice_row(
                            "scan.threshold",
                            "Confidence to file",
                            &[("tentative", "tentative"), ("firm", "firm"), ("certain", "certain")],
                            None,
                            cx,
                        ),
                        self.list_row(
                            "authz.cred_headers",
                            "Credential headers",
                            caption("More request headers that carry a login, besides Cookie, Authorization and the usual token and key headers. Authorization checks replace or drop them when they repeat a request as someone else."),
                            cx,
                        ),
                        h_flex()
                            .flex_none()
                            .min_h(px(34.))
                            .gap_2()
                            .child(div().w(px(LABEL_W)).flex_none().child("Rules and alert filters"))
                            .child(
                                self.button("open-issue-defs", "Open Issue definitions")
                                    .on_click(cx.listener(|app, _, w, cx| {
                                        app.dismiss(w, cx);
                                        app.show_issue_definitions(w, cx);
                                    })),
                            ),
                    ],
                ),
                Page::Collaborator => (
                    "Collaborator (OAST)",
                    {
                        let mut rows = vec![
                        self.text_row("oast.server", "Interactsh server", None, cx),
                        self.text_row(
                            "oast.token",
                            "API key",
                            caption("Sent only to the self-hosted Interactsh server above, never to the public pool. Saved in ~/.kage/config.toml for every project; type a new key and press Enter to replace it, Reset removes it."),
                            cx,
                        ),
                        self.list_row(
                            "oast.domains",
                            "Domains",
                            caption("More payload domains of the same server (-domain a,b,c); the server's host is always one. A known public domain needs Allow public servers."),
                            cx,
                        ),
                        self.text_row(
                            "oast.id_length",
                            "Correlation id length",
                            caption("The server's -cidl (at least 3). Set both lengths, or leave both 0 to measure a self-hosted server once."),
                            cx,
                        ),
                        self.text_row(
                            "oast.nonce_length",
                            "Nonce length",
                            caption("The server's -cidn (at least 3); together with the correlation id length at most 63."),
                            cx,
                        ),
                        self.switch_row(
                            "oast.allow_public",
                            "Allow public servers",
                            caption("Use the public Interactsh pool when no server is set, and allow a known public server among the domains (self-hosting preferred)."),
                            cx,
                        ),
                        self.text_row(
                            "oast.poll_secs",
                            "Poll interval (s)",
                            caption("Seconds between polls while probes are live."),
                            cx,
                        ),
                        h_flex()
                            .flex_none()
                            .min_h(px(34.))
                            .gap_2()
                            .child(div().w(px(LABEL_W)).flex_none().child("Server check"))
                            .child(
                                self.button("oast-check", "Check server")
                                    .disabled(self.settings.config.is_none())
                                    .loading(self.settings.oast_check_task.is_some())
                                    .on_click(cx.listener(|app, _, w, cx| app.check_oast(w, cx))),
                            ),
                        ];
                        if let Some(panel) = self.oast_check_panel(cx) {
                            rows.push(panel);
                        }
                        rows
                    },
                ),
                Page::MailCaptcha => (
                    "Mail & Captcha",
                    vec![
                        self.text_row(
                            "fumi.token",
                            "Mail API token",
                            caption("Saved in ~/.kage/config.toml for every project; used before the vault secret fumi.token and KAGE_FUMI_TOKEN. Type a new token and press Enter to replace it, Reset removes it."),
                            cx,
                        ),
                        self.text_row("captcha.api", "Captcha API", None, cx),
                        self.text_row(
                            "captcha.api_key",
                            "2Captcha API key",
                            caption("Saved in ~/.kage/config.toml for every project; used before the vault secret 2captcha.api_key and KAGE_2CAPTCHA_KEY. Type a new key and press Enter to replace it, Reset removes it."),
                            cx,
                        ),
                        self.text_row(
                            "captcha.cap",
                            "Solves per day",
                            caption("Solves allowed per UTC day across the project."),
                            cx,
                        ),
                    ],
                ),
                Page::Browser => (
                    "Browser",
                    vec![
                        self.text_row("browser.engine", "Engine", None, cx),
                        self.switch_row("browser.widevine", "Widevine", None, cx),
                    ],
                ),
                Page::Project => (
                    "Project",
                    vec![
                        self.text_row(
                            "backup.interval_min",
                            "Backup every",
                            caption("Minutes between automatic .kpack backups while traffic changes; 0 turns them off."),
                            cx,
                        ),
                        self.text_row(
                            "backup.keep",
                            "Backups kept",
                            caption("The newest backups kept in <project>/backups/."),
                            cx,
                        ),
                    ],
                ),
                Page::Appearance | Page::Layout | Page::Shortcuts => ("", Vec::new()),
            };
            v_flex()
                .gap_1()
                .child(self.kage_header(title, cx))
                .when(
                    self.settings.config.is_none() && self.settings.config_task.is_some(),
                    |el| el.child(widgets::label("Loading…", cx)),
                )
                .children(rows)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn pools_round_trip() {
        let v = json!({
            "slow": {"max_concurrent": 2, "delay_ms": 250, "jitter_ms": 10, "backoff": false,
                     "backoff_on": [429, 503], "max_backoff_secs": 60},
            "a": {"max_concurrent": 32, "delay_ms": 0, "jitter_ms": 0, "backoff": true,
                  "backoff_on": [], "max_backoff_secs": 1},
        });
        let text = list_text("pools", Some(&v));
        assert!(text.starts_with("a "), "sorted by name: {text}");
        assert_eq!(parse_list("pools", &text).unwrap(), v);
        assert!(
            parse_list("pools", "x speed=3")
                .unwrap_err()
                .contains("unknown pool field speed")
        );
    }

    #[test]
    fn routes_and_filters_parse() {
        assert_eq!(
            parse_list("net.routes", "*.corp => http://127.0.0.1:3128\n\n").unwrap(),
            json!([{"host": "*.corp", "proxy": "http://127.0.0.1:3128"}])
        );
        assert_eq!(
            parse_list("scan.filters", "xss drop ^https://a/").unwrap(),
            json!([{"rule": "xss", "action": "drop", "url": "^https://a/"}])
        );
        assert!(
            parse_list("scan.filters", "xss nuke")
                .unwrap_err()
                .starts_with("line 1")
        );
        let filters = json!([{"rule": "*", "action": "low", "url": ""}]);
        assert_eq!(
            parse_list("scan.filters", &list_text("scan.filters", Some(&filters))).unwrap(),
            filters
        );
        let overrides =
            json!([{"name": "*.a.test", "ip": "10.0.0.1"}, {"name": "b.test", "ip": "::1"}]);
        assert_eq!(
            parse_list(
                "net.dns_overrides",
                &list_text("net.dns_overrides", Some(&overrides))
            )
            .unwrap(),
            overrides
        );
        assert!(
            parse_list("net.dns_overrides", "a.test => nope")
                .unwrap_err()
                .starts_with("line 1")
        );
        assert_eq!(
            parse_list("net.passthrough", " a.com \nb.com").unwrap(),
            json!(["a.com", "b.com"])
        );
    }

    #[test]
    fn secret_key_is_global_and_write_only() {
        let cfg = KageConfig {
            global: json!({"oast": {"token": "********"}}),
            inherited: json!({"oast": {"token": "********"}}),
            effective: json!({"oast": {"token": "********"}}),
            ..Default::default()
        };
        assert_eq!(cfg.shown(Layer::Project, "oast.token"), None);
        assert_eq!(cfg.source(Layer::Project, "oast.token"), Source::Global);
        assert!(cfg.is_set(Layer::Project, "oast.token"));
        assert_eq!(
            plan_field_save(&cfg, Layer::Project, "oast.token", ""),
            None
        );
        assert_eq!(
            plan_field_save(&cfg, Layer::Project, "oast.token", " k1 "),
            Some(Some(json!("k1")))
        );
    }

    #[test]
    fn source_resolution() {
        let cfg = KageConfig {
            global: json!({"oast": {"server": "g", "poll_secs": 9}}),
            project: json!({"oast": {"server": "p"}}),
            env: vec!["captcha.api".into()],
            ..Default::default()
        };
        assert_eq!(cfg.source(Layer::Project, "oast.server"), Source::Project);
        assert_eq!(cfg.source(Layer::Project, "oast.poll_secs"), Source::Global);
        assert_eq!(cfg.source(Layer::Project, "captcha.api"), Source::Env);
        assert_eq!(cfg.source(Layer::Project, "captcha.cap"), Source::Default);
        assert_eq!(cfg.source(Layer::Global, "oast.server"), Source::Global);
        assert_eq!(cfg.source(Layer::Global, "captcha.api"), Source::Default);
        assert!(cfg.is_set(Layer::Project, "oast.server"));
        assert!(!cfg.is_set(Layer::Project, "oast.poll_secs"));
    }

    #[test]
    fn direct_replaces_an_inherited_upstream() {
        let up = |u: &str| json!({"net": {"upstream": u}});
        let cfg = |global: Value, project: Value, effective: Value| KageConfig {
            inherited: global.clone(),
            global,
            project,
            effective,
            ..KageConfig::default()
        };
        let set_empty = Some(Some(json!("")));
        let own = cfg(json!({}), up("http://p:1"), up("http://p:1"));
        assert_eq!(plan_direct_save(&own, Layer::Project), Some(None));
        // Removed from the project, the global value would apply again.
        let both = cfg(up("http://g:1"), up("http://p:1"), up("http://p:1"));
        assert_eq!(plan_direct_save(&both, Layer::Project), set_empty);
        assert_eq!(plan_direct_save(&both, Layer::Global), Some(None));
        let inherited = cfg(up("http://g:1"), json!({}), up("http://g:1"));
        assert_eq!(plan_direct_save(&inherited, Layer::Project), set_empty);
        let direct = cfg(up("http://g:1"), up(""), up(""));
        assert_eq!(plan_direct_save(&direct, Layer::Project), None);
    }

    #[test]
    fn global_tab_edits_work_under_env_override() {
        // `config.show` computes `inherited` from global + defaults (no env overrides), while
        // `effective` applies environment overrides (`KAGE_OAST_SERVER`).
        let cfg = KageConfig {
            effective: json!({"oast": {"server": "https://env.example"}}),
            inherited: json!({"oast": {"server": ""}}),
            global: json!({}),
            project: json!({}),
            env: vec!["oast.server".into()],
            ..Default::default()
        };
        // Project layer shows the effective env value badged as Env.
        assert_eq!(
            scalar_text(cfg.shown(Layer::Project, "oast.server")),
            "https://env.example"
        );
        assert_eq!(cfg.source(Layer::Project, "oast.server"), Source::Env);

        // Global layer shows the un-overridden default badged as Default, and allows saving
        // even the same string as the active env override into `~/.kage/config.toml`.
        assert_eq!(scalar_text(cfg.shown(Layer::Global, "oast.server")), "");
        assert_eq!(cfg.source(Layer::Global, "oast.server"), Source::Default);
        assert_eq!(
            plan_field_save(&cfg, Layer::Global, "oast.server", "https://env.example"),
            Some(Some(json!("https://env.example")))
        );

        // Once saved to `~/.kage/config.toml`, Global reflects the file value badged Global,
        // and clearing it produces an unset (`Some(None)`).
        let saved = KageConfig {
            effective: json!({"oast": {"server": "https://env.example"}}),
            inherited: json!({"oast": {"server": "https://global.example"}}),
            global: json!({"oast": {"server": "https://global.example"}}),
            project: json!({}),
            env: vec!["oast.server".into()],
            ..Default::default()
        };
        assert_eq!(
            scalar_text(saved.shown(Layer::Global, "oast.server")),
            "https://global.example"
        );
        assert_eq!(saved.source(Layer::Global, "oast.server"), Source::Global);
        assert_eq!(
            plan_field_save(&saved, Layer::Global, "oast.server", "https://env.example"),
            Some(Some(json!("https://env.example")))
        );
        assert_eq!(
            plan_field_save(&saved, Layer::Global, "oast.server", ""),
            Some(None)
        );
    }

    #[test]
    fn structured_pool_round_trip_and_validation() {
        let raw = json!({
            "slow": {
                "max_concurrent": 2,
                "delay_ms": 250,
                "jitter_ms": 10,
                "backoff": false,
                "backoff_on": [429, 503],
                "max_backoff_secs": 90,
            },
            "empty-on": {
                "max_concurrent": 32,
                "delay_ms": 0,
                "jitter_ms": 0,
                "backoff": true,
                "backoff_on": [],
                "max_backoff_secs": 60,
            },
        });
        let entries = pools_from_value(Some(&raw));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "empty-on");
        assert!(
            entries[0].backoff_on.is_empty(),
            "explicit empty backoff_on must not be replaced by defaults"
        );
        for entry in &entries {
            let draft = pool_draft_from_entry(entry);
            let parsed = parse_pool_draft(&draft).expect("round-tripped draft must parse");
            assert_eq!(&parsed, entry);
            assert_eq!(pool_to_config_value(&parsed), raw[&entry.name]);
            let set_args = pool_to_set_args(&parsed);
            assert_eq!(set_args["name"], entry.name);
            assert_eq!(set_args["max_backoff"], entry.max_backoff_secs);
            assert!(
                set_args.get("max_backoff_secs").is_none(),
                "pool.set expects max_backoff rather than max_backoff_secs"
            );
        }

        let merged = pools_map_with_entry(Some(&raw), &entries[0]);
        assert_eq!(merged["slow"], raw["slow"]);
        assert_eq!(merged["empty-on"], raw["empty-on"]);

        let mut bad = pool_draft_from_entry(&PoolEntry::default());
        bad.name = "BadName".into();
        assert!(parse_pool_draft(&bad).is_err());
        bad.name = "ok-1".into();
        bad.max_concurrent = "257".into();
        assert!(parse_pool_draft(&bad).is_err());
        bad.max_concurrent = "4".into();
        bad.backoff_on = "200,99".into();
        assert!(parse_pool_draft(&bad).is_err());
        bad.backoff_on = "503, 429, 503".into();
        bad.max_backoff = "3601".into();
        assert!(parse_pool_draft(&bad).is_err());
        bad.max_backoff = "15".into();
        assert_eq!(
            parse_pool_draft(&bad).expect("valid pool").backoff_on,
            vec![429, 503]
        );
    }

    #[test]
    fn structured_route_and_dns_round_trip_and_reorder() {
        let raw_routes = json!([
            {"host": "*.corp", "proxy": "http://127.0.0.1:3128"},
            {"host": "*.onion", "proxy": "socks5h://127.0.0.1:9050"},
            {"host": "direct.local", "proxy": "direct"},
        ]);
        let round_tripped: Vec<RouteEntry> = routes_from_value(Some(&raw_routes))
            .iter()
            .map(|r| parse_route_draft(&r.host, &r.proxy).expect("route draft must parse"))
            .collect();
        assert_eq!(routes_to_value(&round_tripped), raw_routes);
        assert!(parse_route_draft(" ", "direct").is_err());
        assert!(parse_route_draft("a.test", " ").is_err());

        let raw_dns = json!([
            {"name": "*.a.test", "ip": "10.0.0.1"},
            {"name": "b.test", "ip": "::1"},
        ]);
        let dns = dns_from_value(Some(&raw_dns));
        let dns_round_tripped: Vec<DnsOverrideEntry> = dns
            .iter()
            .map(|d| parse_dns_draft(&d.name, &d.ip).expect("dns draft must parse"))
            .collect();
        assert_eq!(dns_to_value(&dns_round_tripped), raw_dns);
        assert!(parse_dns_draft("a.*.test", "127.0.0.1").is_err());
        assert!(parse_dns_draft("a.test", "not-an-ip").is_err());
    }

    #[test]
    fn list_edits_keep_what_another_client_changed() {
        let after = |mut rows: Vec<&'static str>, op: ListOp<&'static str>| {
            op.apply(&mut rows);
            rows
        };
        // Shown: a, b, c. The CLI has put "new" first since.
        let now = || vec!["new", "a", "b", "c"];
        assert_eq!(after(now(), ListOp::Add("d")), ["new", "a", "b", "c", "d"]);
        let replace = |old| ListOp::Replace {
            ix: 1,
            old,
            new: "B",
        };
        assert_eq!(after(now(), replace("b")), ["new", "a", "B", "c"]);
        assert_eq!(
            after(vec!["a", "c"], replace("b")),
            ["a", "c", "B"],
            "a row deleted meanwhile is added again with what was typed"
        );
        assert_eq!(
            after(now(), ListOp::Remove { ix: 0, old: "a" }),
            ["new", "b", "c"]
        );
        assert_eq!(after(now(), ListOp::Remove { ix: 0, old: "x" }), now());
        let (up, down) = ((1, "b", 0, "a"), (0, "a", 1, "b"));
        for (from, row, to, past) in [up, down] {
            let op = || ListOp::Move {
                from,
                row,
                to,
                past,
            };
            assert_eq!(after(vec!["a", "b", "c"], op()), ["b", "a", "c"]);
            assert_eq!(after(now(), op()), ["new", "b", "a", "c"]);
            assert_eq!(after(vec!["a", "c"], op()), ["a", "c"]);
        }
        // Equal rows: the one shown at the index.
        assert_eq!(
            after(vec!["a", "b", "a"], ListOp::Remove { ix: 2, old: "a" }),
            ["a", "b"]
        );
    }

    #[test]
    fn open_rows_follow_the_list() {
        let old = ["a", "b", "c"];
        for (new, want) in [
            (vec!["a", "b", "c"], Some(1)),
            (vec!["b", "a", "c"], Some(0)),
            (vec!["new", "a", "b"], Some(2)),
            (vec!["a", "c"], None),
        ] {
            let mut slot = Some(1);
            relocate(&mut slot, &old, &new);
            assert_eq!(slot, want, "{new:?}");
        }
        let mut closed = None;
        relocate(&mut closed, &old, &old);
        assert_eq!(closed, None);
    }
}

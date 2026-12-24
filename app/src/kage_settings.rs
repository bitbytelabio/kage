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

/// List keys edited as text, with their placeholders.
pub(super) const LIST_KEYS: [(&str, &str); 9] = [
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
        "pools",
        "name max_concurrent=32 delay_ms=0 jitter_ms=0 backoff=on backoff_on=429,503 max_backoff_secs=60",
    ),
];

/// The Settings dialog's Kage pages: rows that read `config.show` and save through
/// `config.set` / `config.unset` in the selected layer.
mod view {
    use gpui::component::{input::Editor, switch::Switch};

    use super::super::*;
    use super::{
        KageConfig, Layer, Source, key_layer, list_text, parse_list, plan_field_save, scalar_text,
    };
    use settings::{Page, heading, page_of};

    /// How [`Desktop::set_config`] treats the field being edited.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Refill {
        All,
        /// The focused field keeps text the user changed, unless it holds `saved`, the key
        /// just saved.
        KeepEdits {
            saved: &'static str,
        },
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

        pub(in super::super) fn load_config(
            &mut self,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            if cx.global::<Shared>().api.is_none() {
                let s = &mut self.settings;
                s.config = None;
                s.config_task = None;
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
                    app.settings.config_task = None;
                    match result {
                        Ok(cfg) => app.set_config(cfg, Refill::All, window, cx),
                        Err(e) => app.settings.config_error = Some(e),
                    }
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
            s.list_errors.clear();
            let layer = s.layer;
            let keep_edits = |key: &str| match refill {
                Refill::All => false,
                Refill::KeepEdits { saved } => saved != key,
            };
            for (key, input) in &s.fields {
                let shown = scalar_text(cfg.shown(layer, key));
                let edited = keep_edits(key)
                    && input.focus_handle(cx).is_focused(window)
                    && s.config.as_ref().is_some_and(|old| {
                        input.read(cx).value().trim() != scalar_text(old.shown(layer, key))
                    });
                if !edited {
                    fill(input, shown, window, cx);
                }
            }
            for (key, editor) in &s.lists {
                let shown = list_text(key, cfg.shown(layer, key));
                let edited = keep_edits(key)
                    && editor.focus_handle(cx).is_focused(window)
                    && s.config.as_ref().is_some_and(|old| {
                        *editor.read(cx).value() != list_text(key, old.shown(layer, key))
                    });
                if !edited {
                    editor.update(cx, |e, cx| e.set_value(shown, window, cx));
                }
            }
            s.config = Some(cfg);
            cx.notify();
        }

        /// Shows `layer`. The field being edited (clicking a button does not blur it) and every
        /// list editor with unapplied text are saved to the layer they were typed for first,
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
            let focused = s
                .fields
                .iter()
                .find(|(_, input)| input.focus_handle(cx).is_focused(window))
                .map(|(key, _)| *key);
            if let Some(key) = focused
                && let Some(save) = self.field_save(key, cx)
            {
                saves.push((key, save));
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
                self.settings.project.recording = None;
                self.settings.config_error =
                    Some(format!("{key}: {e} — fix it before switching layer"));
                self.settings.list_errors.extend(errors);
                cx.notify();
                return;
            }
            if !saves.is_empty() {
                self.config_calls(saves, Refill::All, Some(layer), window, cx);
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
            let refill = Refill::KeepEdits { saved: key };
            self.config_calls(vec![(key, value)], refill, None, window, cx);
        }

        /// [`Self::config_call`] for each `(key, value)` in turn, so the reply shown, the
        /// last one, holds every change. With `then`, that layer is shown once they all
        /// succeed; a failure keeps the layer and the typed text as they are.
        fn config_calls(
            &mut self,
            saves: Vec<(&'static str, Option<Value>)>,
            refill: Refill,
            then: Option<Layer>,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            let layer = self.settings.layer;
            let calls: Vec<(&'static str, Value)> = saves
                .into_iter()
                .map(|(key, value)| (key, value, key_layer(layer, key).as_str()))
                .map(|(key, value, layer)| match value {
                    Some(value) => (
                        "config.set",
                        json!({"key": key, "value": value, "layer": layer}),
                    ),
                    None => ("config.unset", json!({"key": key, "layer": layer})),
                })
                .collect();
            self.settings.config_error = None;
            self.settings.config_task = Some(shared::spawn(
                window,
                cx,
                move |mut api| async move {
                    let mut cfg = KageConfig::default();
                    for (f, args) in calls {
                        cfg = live::call(&mut api, false, f, args).await?;
                    }
                    Ok(cfg)
                },
                move |app: &mut Self, result: Result<KageConfig, String>, window, cx| {
                    app.settings.config_task = None;
                    match (result, then) {
                        (Ok(cfg), Some(layer)) => {
                            app.settings.layer = layer;
                            app.set_config(cfg, Refill::All, window, cx);
                        }
                        (Ok(cfg), None) => app.set_config(cfg, refill, window, cx),
                        (Err(e), _) => {
                            app.settings.config_error = Some(e);
                            cx.notify();
                        }
                    }
                },
            ));
            cx.notify();
        }

        /// Saves a text field when it differs from what the layer shows; emptied, the
        /// layer's value is removed.
        pub(in super::super) fn commit_field(
            &mut self,
            key: &'static str,
            window: &mut Window,
            cx: &mut Context<Self>,
        ) {
            if let Some(value) = self.field_save(key, cx) {
                self.config_call(key, value, window, cx);
            }
        }

        /// What saving text field `key` sends ([`Self::config_call`]'s `value`); `None` when
        /// it shows the layer's value.
        fn field_save(&self, key: &'static str, cx: &App) -> Option<Option<Value>> {
            let s = &self.settings;
            let (Some(cfg), Some((_, input))) =
                (&s.config, s.fields.iter().find(|(k, _)| *k == key))
            else {
                return None;
            };
            plan_field_save(cfg, s.layer, key, &input.read(cx).value())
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
                    .child(div().w(px(170.)).flex_none().child(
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
            let control = match self.settings.fields.iter().find(|(k, _)| *k == key) {
                Some((_, input)) => div()
                    .max_w(px(360.))
                    .child(self.input(input, label))
                    .into_any_element(),
                None => div().into_any_element(),
            };
            self.kage_row(key, label, control, caption, cx)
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

        fn choice_row(
            &self,
            key: &'static str,
            label: &'static str,
            values: &'static [&'static str],
            cx: &Context<Self>,
        ) -> Div {
            let shown = scalar_text(self.shown(key));
            let control = h_flex()
                .gap_1()
                .children(values.iter().map(|&v| {
                    self.button(id(key, v), v)
                        .selected(shown == v)
                        .disabled(self.settings.config.is_none())
                        .on_click(cx.listener(move |app, _, w, cx| {
                            app.config_call(key, Some(json!(v)), w, cx)
                        }))
                }))
                .into_any_element();
            self.kage_row(key, label, control, None, cx)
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
                        .map(|i| i.proxy_addr.trim_start_matches("http://").to_owned())
                        .filter(|a| !a.is_empty())
                        .unwrap_or_else(|| "—".into());
                    (
                        "Proxy listener",
                        vec![
                            self.text_row(
                                "proxy.listen",
                                "Listener address",
                                Some(format!("Applies when kaged restarts; if the address is taken the daemon falls back to a free port. Listening now on {addr}.").into()),
                                cx,
                            )
                            .child(
                                h_flex().pl(px(178.)).child(
                                    self.button("restart-kaged", "Restart kaged")
                                        .disabled(self.connection.info.is_none())
                                        .on_click(cx.listener(|app, _, w, cx| {
                                            app.daemon_op(HealthOp::Restart, false, w, cx)
                                        })),
                                ),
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
                Page::Connections => {
                    let cli = self
                        .settings
                        .net
                        .net
                        .as_ref()
                        .and_then(|n| n.upstream_cli.clone())
                        .filter(|u| !u.is_empty());
                    let upstream = match cli {
                        Some(u) => format!("Every host without a route. Empty: kaged's --upstream ({u})."),
                        None => "Every host without a route. Empty: direct.".to_owned(),
                    };
                    (
                        "Connections & TLS",
                        vec![
                            self.switch_row("net.verify_upstream", "Verify upstream TLS", None, cx),
                            self.list_row("net.ca_certs", "Extra CA bundles", None, cx),
                            self.text_row("net.upstream", "Upstream proxy", Some(upstream.into()), cx),
                            self.list_row("net.routes", "Upstream proxies", caption("First match wins."), cx),
                            self.list_row(
                                "net.dns_overrides",
                                "DNS overrides",
                                caption("DNS mode (a dns listener) answers these names itself; first match wins."),
                                cx,
                            ),
                            self.switch_row(
                                "net.dns_strip_ech",
                                "Strip ECH in DNS mode",
                                caption("Removes the ech key from HTTPS/SVCB answers so clients send a plain ClientHello (the authority section is dropped)."),
                                cx,
                            ),
                            self.certs_section(cx),
                        ],
                    )
                }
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
                        self.list_row(
                            "pools",
                            "Resource pools",
                            caption("One pool per line; omitted fields take the defaults. 'default' always exists."),
                            cx,
                        ),
                    ],
                ),
                Page::Scanner => (
                    "Scanner",
                    vec![
                        self.choice_row("scan.strength", "Active-scan strength", &["low", "medium", "high"], cx),
                        self.choice_row(
                            "scan.threshold",
                            "Confidence to file",
                            &["tentative", "firm", "certain"],
                            cx,
                        ),
                        h_flex()
                            .flex_none()
                            .min_h(px(34.))
                            .gap_2()
                            .child(div().w(px(170.)).flex_none().child("Rules and alert filters"))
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
                            .child(div().w(px(170.)).flex_none().child("Server check"))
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
}

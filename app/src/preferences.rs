use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use kage_query::filter::FilterSettings;
use kage_rpc::paths::{create_dir_0700, user_config_dir, write_atomic_0600};
use serde::{Deserialize, Serialize};
use tokio::{runtime::Handle, sync::watch, task::JoinHandle};

use super::remote::{Site, Via};

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) enum Preset {
    #[default]
    Dark,
    Light,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) enum Density {
    #[default]
    Compact,
    Default,
    Comfortable,
}

/// The tool tab shown in the main window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Tool {
    #[default]
    Dashboard,
    Target,
    Proxy,
    Browser,
    Identity,
    Intruder,
    Repeater,
    Collaborator,
    Sequencer,
    Decoder,
    Comparer,
    Logger,
    Organizer,
    Discover,
    Scripts,
}

impl Tool {
    pub(super) const ALL: [Tool; 15] = [
        Tool::Dashboard,
        Tool::Target,
        Tool::Proxy,
        Tool::Browser,
        Tool::Identity,
        Tool::Intruder,
        Tool::Repeater,
        Tool::Collaborator,
        Tool::Sequencer,
        Tool::Decoder,
        Tool::Comparer,
        Tool::Logger,
        Tool::Organizer,
        Tool::Discover,
        Tool::Scripts,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Tool::Dashboard => "Dashboard",
            Tool::Target => "Target",
            Tool::Proxy => "Proxy",
            Tool::Browser => "Browser",
            Tool::Identity => "Identity",
            Tool::Intruder => "Intruder",
            Tool::Repeater => "Repeater",
            Tool::Collaborator => "Collaborator",
            Tool::Sequencer => "Sequencer",
            Tool::Decoder => "Decoder",
            Tool::Comparer => "Comparer",
            Tool::Logger => "Logger",
            Tool::Organizer => "Organizer",
            Tool::Discover => "Discover",
            Tool::Scripts => "Scripts",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Recent {
    pub path: PathBuf,
    pub opened_at: i64,
}

/// How a remote project was reached.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum RecentVia {
    /// Over ssh; `kage` is the path of the command there, empty when it is looked up.
    Ssh {
        host: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        kage: String,
    },
    /// Through a control port. Its token is never saved, only the file it was read from.
    Port {
        address: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_file: Option<PathBuf>,
    },
}

/// A project on another machine that was opened from this one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct RecentRemote {
    /// Its data directory there.
    pub data: PathBuf,
    pub opened_at: i64,
    pub via: RecentVia,
}

impl RecentRemote {
    fn is(&self, site: &Site) -> bool {
        let same_way = match (&self.via, site.via()) {
            (RecentVia::Ssh { host, .. }, Some(Via::Ssh(ssh))) => *host == ssh.host,
            (RecentVia::Port { address, .. }, Some(Via::Port(port))) => *address == port.addr,
            _ => false,
        };
        same_way && self.data == site.data()
    }
}

/// The remembered Session Configuration of the launcher.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct StartupChoice {
    pub enforce_scope: bool,
}

/// Intercept's rules, sent with `icpt.on`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct InterceptPrefs {
    /// Held traffic sources; empty: the default browser profile and untagged traffic.
    pub sources: Vec<String>,
    pub requests: bool,
    pub responses: bool,
    pub websocket: bool,
    pub in_scope_only: bool,
    /// Only these hosts (exact or `*.suffix`); empty: any.
    pub hosts: Vec<String>,
    /// Never these hosts; wins over `hosts`.
    pub skip_hosts: Vec<String>,
    pub methods: Vec<String>,
    pub url_regex: String,
    /// A Rhai flow filter; empty: none.
    pub filter: String,
    /// WebSocket messages held while they follow these rules: `c2s` or `s2c`; empty: both.
    pub ws_dir: String,
    /// Seconds until a held item is forwarded unchanged; `0` waits until released.
    pub timeout_secs: u64,
    /// The matchers of held responses; `None`: the request matchers above.
    pub response_rules: Option<InterceptRules>,
    /// The matchers of held WebSocket messages; `None`: the request matchers above.
    pub ws_rules: Option<InterceptRules>,
    /// Forwarding an edit sets `Content-Length` to the body (off: the typed one is sent).
    pub update_length: bool,
    /// Forwarding an edited body compresses it with its original `Content-Encoding`.
    pub reencode: bool,
}

/// One phase's Intercept matchers (the flat fields of [`InterceptPrefs`] are the requests').
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct InterceptRules {
    pub in_scope_only: bool,
    pub hosts: Vec<String>,
    pub skip_hosts: Vec<String>,
    pub methods: Vec<String>,
    pub url_regex: String,
    pub filter: String,
    /// WebSocket messages: `c2s` or `s2c` only; empty: both.
    pub ws_dir: String,
}

impl InterceptPrefs {
    pub(super) fn request_rules(&self) -> InterceptRules {
        InterceptRules {
            in_scope_only: self.in_scope_only,
            hosts: self.hosts.clone(),
            skip_hosts: self.skip_hosts.clone(),
            methods: self.methods.clone(),
            url_regex: self.url_regex.clone(),
            filter: self.filter.clone(),
            ws_dir: self.ws_dir.clone(),
        }
    }

    pub(super) fn set_request_rules(&mut self, r: InterceptRules) {
        self.in_scope_only = r.in_scope_only;
        self.hosts = r.hosts;
        self.skip_hosts = r.skip_hosts;
        self.methods = r.methods;
        self.url_regex = r.url_regex;
        self.filter = r.filter;
        self.ws_dir = r.ws_dir;
    }
}

impl Default for InterceptPrefs {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            requests: true,
            responses: false,
            websocket: false,
            in_scope_only: false,
            hosts: Vec::new(),
            skip_hosts: Vec::new(),
            methods: Vec::new(),
            url_regex: String::new(),
            filter: String::new(),
            ws_dir: String::new(),
            timeout_secs: 0,
            response_rules: None,
            ws_rules: None,
            update_length: true,
            reencode: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Preferences {
    pub preset: Preset,
    pub theme_path: Option<PathBuf>,
    pub accent: Option<String>,
    pub density: Density,
    pub ui_font: String,
    pub ui_size: f32,
    pub mono_font: String,
    pub mono_size: f32,
    pub drawer_fraction: f32,
    pub tool: Tool,
    /// Projects opened from disk, newest first (never temporary ones).
    pub recent: Vec<Recent>,
    /// Projects opened on other machines, newest first.
    pub remote: Vec<RecentRemote>,
    pub startup: Option<StartupChoice>,
    /// The browser profile "Open browser" starts.
    pub default_browser: String,
    pub intercept: InterceptPrefs,
    /// Proxy's HTTP history filter settings.
    pub history_filter: FilterSettings,
    /// Filter presets, table columns and the Logger capture filter.
    pub view: ViewPrefs,
    /// Keystrokes by action name (`kage::Palette`) overriding the defaults; `""` unbinds.
    pub keymap: BTreeMap<String, String>,
    /// The tool tabs' order (tools missing here follow in their default order) and the
    /// hidden ones.
    pub tool_order: Vec<Tool>,
    pub hidden_tools: Vec<Tool>,
}

/// A named Proxy history filter: its settings and search text.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct FilterPreset {
    pub name: String,
    pub settings: FilterSettings,
    pub search: String,
}

/// A named Logger search.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct QueryPreset {
    pub name: String,
    pub query: String,
}

/// What the Logger lists at all: exchanges from these tools (origins; empty: every tool)
/// matching this query (empty: every exchange).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct LoggerCapture {
    pub tools: Vec<String>,
    pub query: String,
}

/// View state the tool views read and change themselves (a global copy; the Desktop
/// persists it on `ToolEvent::ViewPrefs`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct ViewPrefs {
    pub filter_presets: Vec<FilterPreset>,
    pub logger_presets: Vec<QueryPreset>,
    /// History table columns by pane id: the shown column names, in order.
    pub columns: BTreeMap<String, Vec<String>>,
    pub logger_capture: LoggerCapture,
}

impl gpui::Global for ViewPrefs {}

/// Puts `item` in `list`, replacing the one with the same name.
pub(super) fn upsert_named<T>(list: &mut Vec<T>, item: T, name: impl Fn(&T) -> &str) {
    match list.iter().position(|x| name(x) == name(&item)) {
        Some(i) => list[i] = item,
        None => list.push(item),
    }
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            preset: Preset::Dark,
            theme_path: None,
            accent: None,
            density: Density::Compact,
            ui_font: "Inter".into(),
            ui_size: 12.5,
            mono_font: "JetBrains Mono".into(),
            mono_size: 12.5,
            drawer_fraction: 0.35,
            tool: Tool::Dashboard,
            recent: Vec::new(),
            remote: Vec::new(),
            startup: None,
            default_browser: super::browser::BROWSER_PROFILE.into(),
            intercept: InterceptPrefs::default(),
            history_filter: FilterSettings::default(),
            view: ViewPrefs::default(),
            keymap: BTreeMap::new(),
            tool_order: Vec::new(),
            hidden_tools: Vec::new(),
        }
    }
}

pub(super) fn hex(value: &str) -> Option<u32> {
    let digits = value.strip_prefix('#')?;
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

/// Every tool in tab order: `order` first (each once), then the rest in default order.
pub(super) fn ordered_tools(order: &[Tool]) -> Vec<Tool> {
    let mut out: Vec<Tool> = Vec::with_capacity(Tool::ALL.len());
    for &t in order.iter().chain(Tool::ALL.iter()) {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

impl Preferences {
    /// The tabs shown, in order (hidden ones left out).
    pub(super) fn visible_tools(&self) -> Vec<Tool> {
        ordered_tools(&self.tool_order)
            .into_iter()
            .filter(|t| !self.hidden_tools.contains(t))
            .collect()
    }

    /// Moves `tool` by `by` places among the shown tabs (`isize::MIN`: to the front); hidden
    /// tabs are stepped over.
    pub(super) fn move_tool(&mut self, tool: Tool, by: isize) {
        let mut order = ordered_tools(&self.tool_order);
        let Some(i) = order.iter().position(|&t| t == tool) else {
            return;
        };
        if by == isize::MIN {
            let t = order.remove(i);
            order.insert(0, t);
            self.tool_order = order;
            return;
        }
        let visible = self.visible_tools();
        let Some(v) = visible.iter().position(|&t| t == tool) else {
            return;
        };
        let to = v.saturating_add_signed(by).min(visible.len() - 1);
        if to == v {
            return;
        }
        let t = order.remove(i);
        let at = order
            .iter()
            .position(|&x| x == visible[to])
            .unwrap_or(order.len());
        // Right: after the neighbour it passes; left: before it.
        order.insert(if to > v { at + 1 } else { at }, t);
        self.tool_order = order;
    }

    pub(super) fn set_accent(&mut self, value: &str) -> Result<(), &'static str> {
        hex(value).ok_or("Use #RRGGBB, for example #3574F0.")?;
        self.accent = Some(value.to_ascii_uppercase());
        Ok(())
    }

    pub(super) fn remember(&mut self, path: &Path) {
        self.recent.retain(|r| r.path != path);
        self.recent.insert(
            0,
            Recent {
                path: path.to_owned(),
                opened_at: super::events::now(),
            },
        );
        self.recent.truncate(20);
    }

    pub(super) fn forget(&mut self, path: &Path) {
        self.recent.retain(|r| r.path != path);
    }

    /// Puts `site` first among the recent projects of its kind.
    pub(super) fn remember_site(&mut self, site: &Site) {
        let via = match site.via() {
            None => return self.remember(site.data()),
            Some(Via::Ssh(ssh)) => RecentVia::Ssh {
                host: ssh.host.clone(),
                kage: ssh.kage.clone(),
            },
            Some(Via::Port(port)) => RecentVia::Port {
                address: port.addr.clone(),
                token_file: port.token_file.clone(),
            },
        };
        self.forget_remote(site);
        self.remote.insert(
            0,
            RecentRemote {
                data: site.data().to_owned(),
                opened_at: super::events::now(),
                via,
            },
        );
        self.remote.truncate(20);
    }

    pub(super) fn forget_remote(&mut self, site: &Site) {
        self.remote.retain(|r| !r.is(site));
    }

    fn load(dir: &Path) -> io::Result<Self> {
        let text = match fs::read_to_string(dir.join(FILE)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            result => result?,
        };
        let mut p: Self = toml::from_str(&text).map_err(io::Error::other)?;
        p.recent.retain(|r| r.path.is_absolute());
        if p.accent.as_deref().is_some_and(|v| hex(v).is_none())
            || !(0.2..=0.7).contains(&p.drawer_fraction)
            || [p.ui_size, p.mono_size]
                .iter()
                .any(|s| !(10.0..=20.0).contains(s))
            || p.ui_font.trim().is_empty()
            || p.mono_font.trim().is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid appearance settings",
            ));
        }
        Ok(p)
    }

    fn save(&self, dir: &Path) -> io::Result<()> {
        create_dir_0700(dir)?;
        let text = toml::to_string_pretty(self).map_err(io::Error::other)?;
        write_atomic_0600(&dir.join(FILE), text.as_bytes())
    }
}

/// The preferences file in [`directory`].
const FILE: &str = "desktop.toml";

/// `~/.kage` (or `$KAGE_CONFIG_DIR`), shared with the daemon's `config.toml`.
pub(super) fn directory() -> Option<PathBuf> {
    user_config_dir()
}

pub(super) type Receipt = (u64, Result<(), String>);

pub(super) struct Store {
    pub prefs: Preferences,
    pub status: String,
    pub protected: bool,
    revision: u64,
    sender: Option<watch::Sender<(u64, Preferences)>>,
}

impl Store {
    pub(super) fn load(dir: Option<&Path>) -> Self {
        let (prefs, status, protected) = match dir.map(Preferences::load) {
            None => (
                Preferences::default(),
                "Not saved: no user directory.".into(),
                false,
            ),
            Some(Err(e)) => (
                Preferences::default(),
                format!("Not saved: {e}. Reset preferences to replace the file."),
                true,
            ),
            Some(Ok(p)) => (p, String::new(), false),
        };
        Self {
            prefs,
            status,
            protected,
            revision: 0,
            sender: None,
        }
    }

    pub(super) fn start(
        &mut self,
        runtime: &Handle,
        dir: PathBuf,
    ) -> (watch::Receiver<Receipt>, JoinHandle<()>) {
        let (tx, mut rx) = watch::channel((0, self.prefs.clone()));
        self.sender = Some(tx);
        let (notify, receipts) = watch::channel((0, Ok(())));
        let writer = runtime.spawn(async move {
            // Each change replaces the pending snapshot, never the write in progress.
            while rx.changed().await.is_ok() {
                let (rev, prefs) = rx.borrow_and_update().clone();
                let dir = dir.clone();
                let result = tokio::task::spawn_blocking(move || prefs.save(&dir))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()));
                let _ = notify.send_replace((rev, result));
            }
        });
        (receipts, writer)
    }

    pub(super) fn queue(&mut self) {
        if self.protected {
            return;
        }
        if let Some(sender) = &self.sender {
            self.revision += 1;
            self.status = "Saving…".into();
            if sender.send((self.revision, self.prefs.clone())).is_err() {
                self.status = "Not saved: writer stopped.".into();
            }
        }
    }

    pub(super) fn receipt(&mut self, (rev, result): Receipt) {
        if self.revision == rev {
            self.status = match result {
                Ok(()) => "Saved".into(),
                Err(e) => format!("Not saved: {e}"),
            };
        }
    }

    pub(super) fn close(&mut self) {
        self.sender.take();
    }
}

#[cfg(test)]
mod tab_tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn tabs_reorder_hide_and_pin() {
        let mut p = Preferences::default();
        assert_eq!(p.visible_tools(), Tool::ALL);
        p.move_tool(Tool::Scripts, isize::MIN);
        assert_eq!(p.visible_tools()[0], Tool::Scripts);
        p.move_tool(Tool::Scripts, 1);
        assert_eq!(p.visible_tools()[..2], [Tool::Dashboard, Tool::Scripts]);
        p.move_tool(Tool::Dashboard, -1);
        assert_eq!(
            p.visible_tools()[0],
            Tool::Dashboard,
            "the first tab stays first"
        );
        p.hidden_tools.push(Tool::Logger);
        assert!(!p.visible_tools().contains(&Tool::Logger));
        let before_logger = p.visible_tools();
        let comparer = before_logger
            .iter()
            .position(|&t| t == Tool::Comparer)
            .unwrap();
        p.move_tool(Tool::Comparer, 1);
        assert_eq!(
            p.visible_tools()[comparer + 1],
            Tool::Comparer,
            "one click passes the hidden Logger"
        );
        assert_eq!(p.visible_tools().len(), Tool::ALL.len() - 1);
        assert_eq!(
            ordered_tools(&[Tool::Proxy, Tool::Proxy])[..2],
            [Tool::Proxy, Tool::Dashboard],
            "each tool once"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::project::Fixture;
    use super::super::remote::{Env, Port, Ssh};
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn writes_latest_and_protects_corrupt_file() {
        let tmp = Fixture::new("prefs");
        let dir = tmp.0.join("desktop");
        let mut store = Store::load(Some(&dir));
        let (receipts, writer) = store.start(&Handle::current(), dir.clone());
        store.prefs.preset = Preset::Light;
        store.prefs.remember(Path::new("/project"));
        store.prefs.intercept.skip_hosts = vec!["*.google.com".into()];
        store.prefs.history_filter.negative = true;
        store.queue();
        store.prefs.drawer_fraction = 0.61;
        store.prefs.set_accent("#fedcba").unwrap();
        assert!(store.prefs.set_accent("#+12345").is_err());
        assert_eq!(store.prefs.accent.as_deref(), Some("#FEDCBA"));
        store.queue();
        store.close();
        writer.await.unwrap();
        store.receipt(receipts.borrow().clone());
        assert_eq!(store.status, "Saved");
        assert_eq!(Preferences::load(&dir).unwrap(), store.prefs);
        let path = dir.join("desktop.toml");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(&path, "{").unwrap();
        let mut store = Store::load(Some(&dir));
        assert!(store.protected);
        assert_eq!(store.prefs, Preferences::default());
        let (_, writer) = store.start(&Handle::current(), dir);
        store.queue();
        store.close();
        writer.await.unwrap();
        assert_eq!(fs::read(path).unwrap(), b"{");
        assert!(Store::load(None).status.contains("Not saved"));
    }

    #[test]
    fn recent_projects_dedupe_newest_first_capped() {
        let mut p = Preferences::default();
        for i in 0..25 {
            p.remember(Path::new(&format!("/p{i}")));
        }
        p.remember(Path::new("/p10"));
        let paths: Vec<_> = p.recent.iter().map(|r| r.path.clone()).collect();
        assert_eq!(paths.len(), 20);
        assert_eq!(paths[0], Path::new("/p10"));
        assert_eq!(paths[1], Path::new("/p24"));
        assert_eq!(paths.iter().filter(|x| *x == Path::new("/p10")).count(), 1);
        assert!(!paths.contains(&PathBuf::from("/p4")), "oldest dropped");
        p.forget(Path::new("/p10"));
        assert!(!p.recent.iter().any(|r| r.path == Path::new("/p10")));
    }

    #[test]
    fn remote_projects_round_trip_without_their_token() {
        let tmp = Fixture::new("prefs-remote");
        let env = Env::at(&tmp.0);
        let ssh = Ssh::new(Env::at(&tmp.0).into(), "box", "~/bin/kage").expect("host");
        let port = Port::new("127.0.0.1:9000", "s3cret-token", Some("/t/token".into()))
            .expect("control port");
        let over_ssh = Site::remote(&env, Via::Ssh(ssh.into()), "/work/acme/kage-data".into());
        let over_port = Site::remote(&env, Via::Port(port.into()), "/work/acme/kage-data".into());
        let mut p = Preferences::default();
        for site in [&over_ssh, &over_port, &over_ssh] {
            p.remember_site(site);
        }
        assert_eq!(p.remote.len(), 2, "one entry per way to a project");
        assert!(p.recent.is_empty(), "no remote path among the local ones");
        p.save(&tmp.0).expect("save");
        let text = fs::read_to_string(tmp.0.join(FILE)).expect("saved file");
        assert!(!text.contains("s3cret"), "the token is not saved: {text}");
        let mut back = Preferences::load(&tmp.0).expect("load");
        assert_eq!(back.remote, p.remote);
        back.forget_remote(&over_ssh);
        assert!(back.remote.len() == 1 && back.remote[0].is(&over_port));
    }

    #[test]
    fn old_file_loads_with_defaults_and_drops_relative_recent() {
        let tmp = Fixture::new("prefs-old");
        fs::write(
            tmp.0.join(FILE),
            "preset = \"Light\"\n\n[[recent]]\npath = \"rel\"\nopened_at = 1\n\n[[recent]]\npath = \"/abs\"\nopened_at = 2\n",
        )
        .unwrap();
        let p = Preferences::load(&tmp.0).unwrap();
        assert_eq!(p.preset, Preset::Light);
        assert_eq!(p.startup, None);
        assert_eq!(p.recent.len(), 1);
        assert_eq!(p.recent[0].path, Path::new("/abs"));
        fs::write(tmp.0.join(FILE), "preset = \"Dark\"\n").unwrap();
        let p = Preferences::load(&tmp.0).unwrap();
        assert!(p.recent.is_empty());
        assert_eq!(p.startup, None);
    }

    #[test]
    fn intercept_phase_rules_round_trip() {
        let old: Preferences =
            toml::from_str("[intercept]\nhosts = [\"a.test\"]\n").expect("old intercept table");
        assert_eq!(old.intercept.hosts, ["a.test"]);
        assert_eq!(old.intercept.response_rules, None);
        assert_eq!(old.intercept.ws_rules, None);
        let mut p = Preferences::default();
        p.intercept.response_rules = Some(InterceptRules {
            hosts: vec!["b.test".into()],
            in_scope_only: true,
            ..InterceptRules::default()
        });
        let text = toml::to_string_pretty(&p).expect("serializes");
        let back: Preferences = toml::from_str(&text).expect("parses back");
        assert_eq!(back.intercept, p.intercept);
        assert!(
            old.intercept.update_length && old.intercept.reencode,
            "on by default"
        );
        p.intercept.update_length = false;
        p.intercept.reencode = false;
        let text = toml::to_string_pretty(&p).expect("serializes");
        let back: Preferences = toml::from_str(&text).expect("parses back");
        assert!(!back.intercept.update_length && !back.intercept.reencode);
        let mut q = p.intercept.clone();
        q.set_request_rules(InterceptRules {
            methods: vec!["POST".into()],
            ..InterceptRules::default()
        });
        assert_eq!(q.request_rules().methods, ["POST"]);
        assert!(q.hosts.is_empty());
    }
}

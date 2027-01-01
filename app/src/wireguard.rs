//! WireGuard in Settings. Connections & TLS: the stored tunnels (`net.wg_ls`, `net.wg_add`,
//! `net.wg_rm`), and the picker that names them in "Upstream proxy" and in a route. Proxy
//! listener: the devices of Kage's own WireGuard listener (`listen.devices`), whose config is
//! shown as text and as a QR code.

use std::io::Read as _;
use std::path::Path;
use std::sync::LazyLock;

use gpui::component::{
    input::{Editor, EditorState},
    menu::{DropdownMenu as _, PopupMenuItem},
};
use serde::Deserialize;

use super::*;
use kage_settings::{KageConfig, at, routes_from_value, scalar_text};
use settings::Page;

/// Time between two reads of the tunnels' and devices' state while their page is open.
const REFRESH: Duration = Duration::from_secs(3);
/// Largest config kaged takes.
const MAX_CONF: u64 = 16 << 10;
/// The setting an [`Upstream`] is picked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Place {
    /// `net.upstream`, saved as it is picked.
    Upstream,
    /// The route form's field, saved with the form.
    Route,
}

impl Place {
    fn id(self, what: &str) -> ElementId {
        let place = match self {
            Self::Upstream => "upstream",
            Self::Route => "route",
        };
        ElementId::Name(format!("{place}-{what}").into())
    }
}

/// Where traffic goes out: a value of `net.upstream` or of a route's `proxy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Upstream {
    Direct,
    /// `wireguard://NAME[,NAME…][?mode=rotate]`: the first tunnel that works, or with `rotate`
    /// one per host, in turn.
    Tunnels {
        names: Vec<String>,
        rotate: bool,
    },
    /// Anything else as typed; kaged checks it.
    Url(String),
}

impl Upstream {
    pub(super) fn parse(text: &str) -> Self {
        let text = text.trim();
        if text.is_empty() || text.eq_ignore_ascii_case("direct") {
            return Self::Direct;
        }
        Self::parse_tunnels(text).unwrap_or_else(|| Self::Url(text.to_owned()))
    }

    /// `None` unless kaged would take `text` as a `wireguard://` URL.
    fn parse_tunnels(text: &str) -> Option<Self> {
        let (scheme, rest) = text.split_once("://")?;
        if !scheme.eq_ignore_ascii_case("wireguard") {
            return None;
        }
        let (names, query) = rest.split_once('?').unwrap_or((rest, "mode=failover"));
        let rotate = match query {
            "mode=failover" => false,
            "mode=rotate" => true,
            _ => return None,
        };
        let names: Vec<String> = names
            .strip_suffix('/')
            .unwrap_or(names)
            .split(',')
            .map(str::to_owned)
            .collect();
        let valid = names
            .iter()
            .enumerate()
            .all(|(i, n)| valid_tunnel_name(n) && !names[..i].contains(n));
        valid.then_some(Self::Tunnels { rotate, names })
    }

    /// The value `place` stores.
    pub(super) fn text(&self, place: Place) -> String {
        match self {
            Self::Direct if place == Place::Route => "direct".to_owned(),
            Self::Direct => String::new(),
            Self::Tunnels { names, rotate } => {
                let mode = if *rotate { "?mode=rotate" } else { "" };
                format!("wireguard://{}{mode}", names.join(","))
            }
            Self::Url(url) => url.clone(),
        }
    }

    /// Editing a list changes just its names, not the spelling of a hand-entered URL or
    /// its explicit mode. A single tunnel can still carry the mode for the next addition.
    fn picked_text(&self, place: Place, previous: &str) -> String {
        if let Self::Tunnels { names, rotate } = self
            && let Self::Tunnels { rotate: old, .. } = Self::parse(previous)
            && *rotate == old
            && let Some((scheme, rest)) = previous.trim().split_once("://")
        {
            let end = rest.find(['/', '?']).unwrap_or(rest.len());
            return format!("{scheme}://{}{}", names.join(","), &rest[end..]);
        }
        self.text(place)
    }

    fn names(&self) -> &[String] {
        match self {
            Self::Tunnels { names, .. } => names,
            _ => &[],
        }
    }
}

/// Whether `name` can name a tunnel, as `net.wg_add` decides.
fn valid_tunnel_name(name: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 64
        && name.bytes().next().is_some_and(alnum)
        && name
            .bytes()
            .all(|b| alnum(b) || matches!(b, b'.' | b'_' | b'-'))
}

/// A tunnel name made of a file name without its extension; empty when nothing of it can be used.
fn tunnel_name(stem: &str) -> String {
    let name: String = stem
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '.' | '_' | '-' => c,
            _ => '-',
        })
        .collect();
    name.trim_start_matches(['.', '_', '-'])
        .chars()
        .take(64)
        .collect()
}

/// `url` with the password of its user hidden.
pub(super) fn without_password(url: &str) -> String {
    let start = match url.split_once(':') {
        // The URL parser accepts HTTP authorities with missing or extra slashes too.
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
        {
            url.len() - rest.trim_start_matches(['/', '\\']).len()
        }
        _ => url.find("://").map_or(0, |i| i + 3),
    };
    let end = url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| start + i);
    let Some(at) = url[start..end].rfind('@').map(|i| start + i) else {
        return url.to_owned();
    };
    match url[start..at].find(':') {
        Some(i) => format!("{}:•••{}", &url[..start + i], &url[at..]),
        None => url.to_owned(),
    }
}

/// The state of a tunnel that is stored or only named.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum TunnelState {
    /// Connects when traffic needs it.
    Idle,
    Connecting,
    Up,
    Down,
    /// Named by a setting, but not in `net.wg_ls`.
    NotStored,
    /// One a newer kaged has.
    #[default]
    #[serde(other)]
    Unknown,
}

impl TunnelState {
    fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Connecting => "connecting",
            Self::Up => "up",
            Self::Down => "down",
            Self::NotStored => "not stored",
            Self::Unknown => "unknown",
        }
    }

    fn color(self, cx: &App) -> Hsla {
        let t = cx.theme();
        match self {
            Self::Up => t.success,
            Self::Connecting => t.warning,
            Self::Down | Self::NotStored => t.danger,
            Self::Idle | Self::Unknown => t.muted_foreground,
        }
    }

    /// Whether traffic sent there fails.
    fn is_broken(self) -> bool {
        matches!(self, Self::Down | Self::NotStored)
    }
}

/// A `net.wg_ls` item.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(super) struct Tunnel {
    name: String,
    endpoint: String,
    state: TunnelState,
    last_handshake_secs: Option<u64>,
    rx_bytes: u64,
    tx_bytes: u64,
    connections: u64,
    error: String,
}

/// The reply of every `net.wg_*` function.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct TunnelList {
    items: Vec<Tunnel>,
    meta: ListMeta,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct ListMeta {
    /// The stored configs that cannot be used.
    warnings: Vec<String>,
}

impl TunnelList {
    /// Whether a config is stored as `name`, a broken one included.
    fn holds(&self, name: &str) -> bool {
        let file = format!("/{name}.conf");
        self.items.iter().any(|t| t.name == name)
            || self.meta.warnings.iter().any(|w| w.contains(&file))
    }
}

/// The state of tunnel `name`; `None` while the tunnels are not read yet.
fn state_of(name: &str, tunnels: Option<&[Tunnel]>) -> Option<TunnelState> {
    let stored = tunnels?.iter().find(|t| t.name == name);
    Some(stored.map_or(TunnelState::NotStored, |t| t.state))
}

fn name_and_state(name: &str, tunnels: Option<&[Tunnel]>) -> String {
    match state_of(name, tunnels) {
        Some(state) => format!("{name} ({})", state.label()),
        None => name.to_owned(),
    }
}

/// How a list shows an upstream.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct UpstreamLabel {
    /// Tunnels by name with their state; a URL without its password.
    pub text: String,
    /// Whether one of its tunnels does not work.
    pub broken: bool,
}

impl UpstreamLabel {
    pub(super) fn new(upstream: &Upstream, tunnels: Option<&[Tunnel]>) -> Self {
        let text = match upstream {
            Upstream::Direct => "Direct".to_owned(),
            Upstream::Url(url) => without_password(url),
            Upstream::Tunnels { names, rotate } => {
                let list: Vec<String> = names.iter().map(|n| name_and_state(n, tunnels)).collect();
                let how = match (names.len(), rotate) {
                    (1, _) => "",
                    (_, true) => " · rotated by host",
                    (_, false) => " · first that works",
                };
                format!("{}{how}", list.join(", "))
            }
        };
        let broken = upstream
            .names()
            .iter()
            .any(|n| state_of(n, tunnels).is_some_and(TunnelState::is_broken));
        Self { text, broken }
    }
}

/// The settings that send traffic of this project through tunnel `name`, which kaged then does
/// not remove. `cli` is kaged's `--upstream`.
fn uses(cfg: &KageConfig, cli: Option<&str>, name: &str) -> Vec<String> {
    let through = |text: &str| Upstream::parse(text).names().iter().any(|n| n == name);
    let upstream = scalar_text(at(&cfg.effective, "net.upstream"));
    let mut out = Vec::new();
    if through(&upstream) {
        out.push("the upstream proxy".to_owned());
    } else if upstream.is_empty() && cli.is_some_and(through) {
        out.push("kaged's --upstream".to_owned());
    }
    out.extend(
        routes_from_value(at(&cfg.effective, "net.routes"))
            .into_iter()
            .filter(|r| through(&r.proxy))
            .map(|r| format!("the route for {}", r.host)),
    );
    out
}

/// What stands for hidden key `i` in the config editor.
fn key_mark(i: usize) -> String {
    format!("‹hidden key {}›", i + 1)
}

/// Moves every complete private and preshared key of the wg-quick text to `keys` and returns the
/// text with marks in their place; `None` when it holds none. Match the key itself even on a
/// commented-out line or if a paste has left other text after it.
fn hide_keys(text: &str, keys: &mut Vec<String>) -> Option<String> {
    static SECRET: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i:\b(?:PrivateKey|PresharedKey))\s*=\s*([A-Za-z0-9+/]{43}=)")
            .expect("wg-quick secret key")
    });
    let mut out = String::new();
    let mut start = 0;
    for matched in SECRET.captures_iter(text) {
        let key = matched.get(1).expect("key capture");
        out.push_str(&text[start..key.start()]);
        out.push_str(&key_mark(keys.len()));
        keys.push(key.as_str().to_owned());
        start = key.end();
    }
    if start == 0 {
        return None;
    }
    out.push_str(&text[start..]);
    Some(out)
}

/// The text [`hide_keys`] was given.
fn show_keys(text: &str, keys: &[String]) -> String {
    keys.iter()
        .enumerate()
        .fold(text.to_owned(), |text, (i, key)| {
            text.replace(&key_mark(i), key)
        })
}

/// The text of the config file at `path`.
fn read_conf(path: &Path) -> Result<String, String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_CONF + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("Could not read {name}: {e}"))?;
    if bytes.len() as u64 > MAX_CONF {
        return Err(format!(
            "{name} is larger than 16 KiB. Choose a wg-quick file."
        ));
    }
    String::from_utf8(bytes).map_err(|_| format!("{name} is not text. Choose a wg-quick file."))
}

fn bytes_text(n: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut n = n as f64 / 1024.;
    let mut unit = 0;
    while n >= 1023.95 && unit + 1 < UNITS.len() {
        n /= 1024.;
        unit += 1;
    }
    format!("{n:.1} {}", UNITS[unit])
}

fn ago(secs: Option<u64>) -> String {
    match secs {
        None => "—".to_owned(),
        Some(s @ 0..=119) => format!("{s} s ago"),
        Some(s @ 120..=7199) => format!("{} min ago", s / 60),
        Some(s) => format!("{} h ago", s / 3600),
    }
}

/// A `listen.devices` item.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Device {
    name: String,
    last_handshake_secs: Option<u64>,
    rx_bytes: u64,
    tx_bytes: u64,
    /// Only in a revealing reply.
    conf: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DeviceList {
    items: Vec<Device>,
    meta: DeviceMeta,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct DeviceMeta {
    /// What the devices dial.
    endpoint: String,
}

/// A QR code: its dark modules, row by row.
#[derive(Clone, Debug)]
struct Qr {
    width: usize,
    dark: Rc<[bool]>,
}

impl Qr {
    /// `None` when `text` does not fit one.
    fn new(text: &str) -> Option<Self> {
        let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L).ok()?;
        let width = code.width();
        let dark = code
            .into_colors()
            .into_iter()
            .map(|c| c == qrcode::Color::Dark)
            .collect();
        Some(Self { width, dark })
    }

    /// Dark on white in every theme and in whole pixels, as cameras expect it, with the margin
    /// the standard asks for.
    fn view(&self) -> impl IntoElement {
        const MARGIN: usize = 4;
        const MODULE: f32 = 4.;
        let at = |modules: usize| px(modules as f32 * MODULE);
        let side = at(self.width + 2 * MARGIN);
        let qr = self.clone();
        let code = canvas(
            |_, _, _| (),
            move |bounds, (), window, _| {
                for (y, row) in qr.dark.chunks(qr.width).enumerate() {
                    let mut x = 0;
                    while x < row.len() {
                        let run = row[x..].iter().take_while(|dark| **dark).count();
                        if run > 0 {
                            let origin = bounds.origin + point(at(x + MARGIN), at(y + MARGIN));
                            let run = Bounds::new(origin, size(at(run), at(1)));
                            window.paint_quad(gpui::fill(run, black()));
                        }
                        x += run.max(1);
                    }
                }
            },
        )
        .size(side);
        div()
            .id("wg-device-qr")
            .flex_none()
            .rounded(px(6.))
            .overflow_hidden()
            .bg(white())
            .child(code)
    }
}

/// The config of one device, on screen because the user asked for it.
struct ShownDevice {
    name: String,
    conf: Entity<EditorState>,
    qr: Option<Qr>,
}

/// The open device panel of the wireguard listener.
#[derive(Default)]
struct DevicePanel {
    /// `None` before the first reply.
    list: Option<DeviceList>,
    shown: Option<ShownDevice>,
    copied: bool,
    error: Option<String>,
    reveal_error: Option<String>,
    task: Option<Task<()>>,
    /// A revealing call, apart from `task` so a refresh never drops it.
    reveal: Option<Task<()>>,
}

pub(super) struct WgForms {
    /// `net.wg_ls`; `None` before the first reply.
    tunnels: Option<Vec<Tunnel>>,
    warnings: Vec<String>,
    list_error: Option<String>,
    list_task: Option<Task<()>>,
    refresh: Option<Task<()>>,
    page: Option<Page>,
    open: bool,
    name: Entity<InputState>,
    /// The wg-quick text, its keys replaced by marks.
    conf: Entity<EditorState>,
    /// The keys behind the marks of `conf`.
    keys: Vec<String>,
    form_error: Option<String>,
    /// The stored tunnel Save was pressed for: replace it?
    confirm_replace: Option<String>,
    form_task: Option<Task<()>>,
    picker: Option<Task<()>>,
    confirm_rm: Option<String>,
    rm_error: Option<String>,
    rm_task: Option<Task<()>>,
    /// Where "Several tunnels…" was picked: its panel is open before two are chosen.
    several: Option<Place>,
    devices: Option<DevicePanel>,
}

impl WgForms {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let name = field("us (a–z, 0–9, . _ -)", window, cx);
        cx.subscribe_in(&name, window, |app, _, e: &InputEvent, window, cx| {
            if matches!(e, InputEvent::PressEnter { .. }) {
                app.save_tunnel(IfStored::Ask, window, cx);
            } else if matches!(e, InputEvent::Change)
                && app.settings.wg.confirm_replace.take().is_some()
            {
                cx.notify();
            }
        })
        .detach();
        let conf = cx.new(|cx| {
            EditorState::new(window, cx)
                .line_number(true)
                .soft_wrap(false)
                .placeholder("[Interface]\nPrivateKey = …\nAddress = 10.7.0.2/32\n\n[Peer]\nPublicKey = …\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0")
        });
        cx.subscribe_in(&conf, window, |app, conf, e: &InputEvent, window, cx| {
            if matches!(e, InputEvent::Change) {
                let text = conf.read(cx).value();
                if let Some(shown) = hide_keys(&text, &mut app.settings.wg.keys) {
                    conf.update(cx, |s, cx| {
                        // What follows the cursor is the same in both.
                        let rest = text.len() - s.cursor().min(text.len());
                        let cursor = shown.len().saturating_sub(rest);
                        s.set_value(shown, window, cx);
                        s.set_selected_range(cursor..cursor, cx);
                    });
                }
            }
        })
        .detach();
        Self {
            tunnels: None,
            warnings: Vec::new(),
            list_error: None,
            list_task: None,
            refresh: None,
            page: None,
            open: false,
            name,
            conf,
            keys: Vec::new(),
            form_error: None,
            confirm_replace: None,
            form_task: None,
            picker: None,
            confirm_rm: None,
            rm_error: None,
            rm_task: None,
            several: None,
            devices: None,
        }
    }

    /// Forgets the previous project's tunnels, and every key typed or shown.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut App) {
        self.reconnect();
        self.reset_ui(window, cx);
    }

    /// Discard stale replies and confirmations, but keep an open draft across restarts.
    pub(super) fn reconnect(&mut self) {
        self.tunnels = None;
        self.warnings.clear();
        self.list_error = None;
        self.list_task = None;
        self.refresh = None;
        self.page = None;
        self.rm_task = None;
        self.form_task = None;
        self.confirm_rm = None;
        self.confirm_replace = None;
        self.devices = None;
    }

    /// Closes the forms, questions and panels.
    pub(super) fn reset_ui(&mut self, window: &mut Window, cx: &mut App) {
        self.close_form(window, cx);
        self.confirm_rm = None;
        self.rm_error = None;
        self.several = None;
        self.devices = None;
    }

    fn close_form(&mut self, window: &mut Window, cx: &mut App) {
        self.open = false;
        self.form_error = None;
        self.confirm_replace = None;
        self.form_task = None;
        self.picker = None;
        self.set_conf("", window, cx);
    }

    fn open_form(&mut self, name: &str, window: &mut Window, cx: &mut App) {
        self.close_form(window, cx);
        fill(&self.name, name.to_owned(), window, cx);
        self.confirm_rm = None;
        self.open = true;
        if name.is_empty() {
            self.name.focus_handle(cx).focus(window, cx);
        } else {
            self.conf.focus_handle(cx).focus(window, cx);
        }
    }

    fn set_conf(&mut self, text: &str, window: &mut Window, cx: &mut App) {
        self.keys.clear();
        let shown = hide_keys(text, &mut self.keys).unwrap_or_else(|| text.to_owned());
        self.conf.update(cx, |s, cx| s.set_value(shown, window, cx));
    }

    fn set_list(&mut self, list: TunnelList) {
        self.tunnels = Some(list.items);
        self.warnings = list.meta.warnings;
        self.list_error = None;
    }

    pub(super) fn tunnels(&self) -> Option<&[Tunnel]> {
        self.tunnels.as_deref()
    }

    pub(super) fn close_devices(&mut self) {
        self.devices = None;
    }

    pub(super) fn hide_device_config(&mut self) {
        if let Some(panel) = &mut self.devices {
            panel.reveal = None;
            panel.shown = None;
            panel.copied = false;
            panel.reveal_error = None;
        }
    }
}

/// What [`Desktop::save_tunnel`] does when a tunnel of that name is stored already.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IfStored {
    Ask,
    Replace,
}

/// What a device's config is read for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reveal {
    Show,
    Copy,
}

/// What [`Desktop::save_tunnel`] did.
enum Saved {
    Stored(TunnelList),
    /// The name is taken: nothing was stored.
    Taken(String),
}

/// An item of the upstream picker.
#[derive(Clone)]
enum Pick {
    Direct,
    Tunnel(String),
    Several,
    Url,
}

impl Desktop {
    /// Start each read when its page opens, including via search. No form is refilled.
    pub(super) fn wireguard_page_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let page = self.shown_page(cx);
        let wg = &mut self.settings.wg;
        if page == wg.page {
            return;
        }
        wg.page = page;
        if page != Some(Page::Proxy) {
            wg.close_devices();
        }
        if page == Some(Page::Connections) {
            self.load_tunnels(window, cx);
        } else {
            wg.list_task = None;
        }
    }

    /// Reads the tunnels or devices every [`REFRESH`] while their page is open.
    pub(super) fn watch_wireguard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.wg.list_task = None;
        self.settings.wg.page = None;
        self.wireguard_page_changed(window, cx);
        self.settings.wg.refresh = Some(cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(REFRESH).await;
                let open = this.update_in(cx, |app, window, cx| {
                    if app.overlay != Some(Overlay::Settings) {
                        app.settings.wg.list_task = None;
                        app.settings.wg.close_devices();
                        return false;
                    }
                    match app.shown_page(cx) {
                        Some(Page::Connections) => app.load_tunnels(window, cx),
                        Some(Page::Proxy) if app.settings.wg.devices.is_some() => {
                            app.load_devices(window, cx)
                        }
                        _ => {}
                    }
                    true
                });
                if !matches!(open, Ok(true)) {
                    return;
                }
            }
        }));
    }

    fn load_tunnels(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // A reply of an add or a remove is newer than one asked for before it.
        let wg = &self.settings.wg;
        let busy = wg.list_task.is_some() || wg.form_task.is_some() || wg.rm_task.is_some();
        if busy || cx.global::<Shared>().api.is_none() {
            return;
        }
        self.settings.wg.list_task = Some(shared::request_abortable(
            window,
            cx,
            false,
            "net.wg_ls",
            json!({}),
            |app: &mut Self, r: Result<TunnelList, String>, _, _| {
                let wg = &mut app.settings.wg;
                wg.list_task = None;
                match r {
                    Ok(list) => wg.set_list(list),
                    Err(e) => wg.list_error = Some(format!("Could not read the tunnels: {e}")),
                }
            },
        ));
    }

    /// Stores the form's tunnel.
    fn save_tunnel(&mut self, if_stored: IfStored, window: &mut Window, cx: &mut Context<Self>) {
        let wg = &mut self.settings.wg;
        if wg.form_task.is_some() || wg.rm_task.is_some() {
            return;
        }
        let name = wg.name.read(cx).value().trim().to_owned();
        let conf = show_keys(&wg.conf.read(cx).value(), &wg.keys);
        let confirmed = wg.confirm_replace.take();
        let replace = if_stored == IfStored::Replace && confirmed.as_deref() == Some(name.as_str());
        wg.form_error = if !valid_tunnel_name(&name) {
            Some(
                "Enter a name of a–z, 0–9, . _ and -, starting with a letter or a digit."
                    .to_owned(),
            )
        } else if conf.trim().is_empty() {
            Some("Paste the config, or read it from a file.".to_owned())
        } else {
            None
        };
        if wg.form_error.is_some() {
            cx.notify();
            return;
        }
        // A list asked for before would show the tunnels without this one.
        wg.list_task = None;
        wg.form_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                if !replace {
                    let list: TunnelList =
                        live::call(&mut api, true, "net.wg_ls", json!({})).await?;
                    if list.holds(&name) {
                        return Ok(Saved::Taken(name));
                    }
                }
                let args = json!({"name": name, "conf": conf});
                let list = live::call(&mut api, false, "net.wg_add", args).await?;
                Ok(Saved::Stored(list))
            },
            |app: &mut Self, r: Result<Saved, String>, window, cx| {
                let wg = &mut app.settings.wg;
                wg.form_task = None;
                match r {
                    Ok(Saved::Stored(list)) => {
                        wg.set_list(list);
                        wg.close_form(window, cx);
                    }
                    Ok(Saved::Taken(name)) => wg.confirm_replace = Some(name),
                    Err(e) => wg.form_error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn remove_tunnel(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let wg = &mut self.settings.wg;
        wg.rm_error = None;
        wg.list_task = None;
        wg.rm_task = Some(shared::request(
            window,
            cx,
            true,
            "net.wg_rm",
            json!({"name": name}),
            |app: &mut Self, r: Result<TunnelList, String>, _, _| {
                let wg = &mut app.settings.wg;
                wg.rm_task = None;
                wg.confirm_rm = None;
                match r {
                    Ok(list) => wg.set_list(list),
                    Err(e) => wg.rm_error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Fills the form from a file the user chooses; its name names the tunnel unless one is typed.
    fn read_tunnel_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.wg.picker = Some(shared::pick_path(
            window,
            cx,
            "Read",
            |app: &mut Self, path, window, cx| {
                let Some(path) = path else {
                    return;
                };
                let name = tunnel_name(&path.file_stem().unwrap_or_default().to_string_lossy());
                let job = app.runtime.spawn_blocking(move || read_conf(&path));
                app.settings.wg.picker = Some(cx.spawn_in(window, async move |this, cx| {
                    let text = job.await.map_err(|e| e.to_string()).and_then(|r| r);
                    let _ = this.update_in(cx, |app, window, cx| {
                        let wg = &mut app.settings.wg;
                        wg.form_error = None;
                        wg.confirm_replace = None;
                        match text {
                            Ok(text) => {
                                wg.set_conf(&text, window, cx);
                                if wg.name.read(cx).value().trim().is_empty() {
                                    fill(&wg.name, name, window, cx);
                                }
                            }
                            Err(e) => wg.form_error = Some(e),
                        }
                        cx.notify();
                    });
                }));
            },
        ));
    }

    fn upstream_input(&self, place: Place) -> Option<&Entity<InputState>> {
        match place {
            Place::Route => Some(self.settings.structured.route_proxy()),
            Place::Upstream => self
                .settings
                .fields
                .iter()
                .find(|(key, _)| *key == "net.upstream")
                .map(|(_, input)| input),
        }
    }

    fn upstream_text(&self, place: Place, cx: &App) -> String {
        self.upstream_input(place)
            .map(|input| input.read(cx).value().to_string())
            .unwrap_or_default()
    }

    fn set_upstream(
        &mut self,
        place: Place,
        to: &Upstream,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(input) = self.upstream_input(place) {
            let text = to.picked_text(place, &input.read(cx).value());
            fill(input, text, window, cx);
        }
        if place == Place::Upstream {
            self.commit_field("net.upstream", *to == Upstream::Direct, window, cx);
        }
        cx.notify();
    }

    fn pick_upstream(
        &mut self,
        place: Place,
        pick: Pick,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.settings.wg.several = matches!(pick, Pick::Several).then_some(place);
        match pick {
            Pick::Direct => self.set_upstream(place, &Upstream::Direct, window, cx),
            Pick::Tunnel(name) => {
                let now = Upstream::parse(&self.upstream_text(place, cx));
                if now.names() != [name.as_str()] {
                    let names = vec![name];
                    let rotate = false;
                    self.set_upstream(place, &Upstream::Tunnels { names, rotate }, window, cx);
                }
            }
            Pick::Several => {}
            // The value stays until another is typed over it: emptied, it would mean direct.
            // Deferred until the menu has closed and given the focus back.
            Pick::Url => cx.defer_in(window, move |app, window, cx| {
                if let Some(input) = app.upstream_input(place) {
                    input.clone().update(cx, |s, cx| {
                        s.focus(window, cx);
                        s.select_all(window, cx);
                    });
                }
            }),
        }
        cx.notify();
    }

    /// The button beside an upstream's text field: what the text means, and a menu to choose it.
    pub(super) fn upstream_picker(&self, place: Place, cx: &Context<Self>) -> impl IntoElement {
        let text = self.upstream_text(place, cx);
        let now = Upstream::parse(&text);
        let tunnels = self.settings.wg.tunnels.clone();
        let direct = if place == Place::Upstream && self.cli_upstream().is_some() {
            "kaged's --upstream"
        } else {
            "Direct"
        };
        let label = match &now {
            _ if place == Place::Route && text.trim().is_empty() => "Choose…".to_owned(),
            Upstream::Direct => direct.to_owned(),
            Upstream::Tunnels { names, .. } if names.len() == 1 => format!("Tunnel {}", names[0]),
            Upstream::Tunnels { names, .. } => format!("{} tunnels", names.len()),
            Upstream::Url(_) => "URL".to_owned(),
        };
        let busy = place == Place::Upstream
            && (self.settings.config.is_none() || self.settings.config_task.is_some());
        let view = cx.weak_entity();
        self.button(place.id("picker"), label.clone())
            .ghost()
            .bg(self.metrics.input_bg)
            .border_1()
            .border_color(cx.theme().input)
            .child(Icon::new(IconName::ChevronDown).xsmall())
            .accessibility_label(format!("Choose the upstream: {label}"))
            .disabled(busy)
            .dropdown_menu(move |menu, _, _| {
                let item = |label: String, checked: bool, pick: Pick| {
                    let view = view.clone();
                    PopupMenuItem::new(label)
                        .checked(checked)
                        .on_click(move |_, window, cx| {
                            let pick = pick.clone();
                            let _ = view
                                .update(cx, |app, cx| app.pick_upstream(place, pick, window, cx));
                        })
                };
                let chosen = !text.trim().is_empty() || place == Place::Upstream;
                let mut menu = menu
                    .item(item(
                        direct.to_owned(),
                        chosen && now == Upstream::Direct,
                        Pick::Direct,
                    ))
                    .separator();
                let stored = tunnels.as_deref().unwrap_or_default();
                if stored.is_empty() {
                    let none = if tunnels.is_some() {
                        "No WireGuard tunnels: add one above"
                    } else {
                        "Reading the WireGuard tunnels…"
                    };
                    menu = menu.item(PopupMenuItem::new(none).disabled(true));
                } else {
                    menu = menu.label("WireGuard tunnel");
                }
                for t in stored {
                    let only = now.names() == [t.name.as_str()];
                    let label = name_and_state(&t.name, tunnels.as_deref());
                    menu = menu.item(item(label, only, Pick::Tunnel(t.name.clone())));
                }
                if stored.len() > 1 {
                    let several = now.names().len() > 1;
                    menu = menu.item(item("Several tunnels…".into(), several, Pick::Several));
                }
                let url = matches!(now, Upstream::Url(_));
                menu = menu
                    .separator()
                    .item(item("Proxy URL…".into(), url, Pick::Url));
                if stored.len() > 12 {
                    menu = menu.scrollable(true).max_h(px(360.));
                }
                menu
            })
    }

    /// The panel that chooses several tunnels, their order and how they share the traffic.
    pub(super) fn tunnel_set(&self, place: Place, cx: &Context<Self>) -> Option<Div> {
        let t = cx.theme();
        let (names, rotate) = match Upstream::parse(&self.upstream_text(place, cx)) {
            Upstream::Tunnels { names, rotate } => (names, rotate),
            _ => (Vec::new(), false),
        };
        if names.len() < 2 && self.settings.wg.several != Some(place) {
            return None;
        }
        let busy = self.settings.config_task.is_some();
        let tunnels = self.settings.wg.tunnels();
        let others = tunnels
            .unwrap_or_default()
            .iter()
            .map(|t| &t.name)
            .filter(|n| !names.contains(n));
        let toggles: Vec<Button> = names
            .iter()
            .chain(others)
            .map(|name| {
                let at = names.iter().position(|n| n == name);
                let mut label = name_and_state(name, tunnels);
                if let Some(i) = at {
                    label = format!("{}. {label}", i + 1);
                }
                // Without any tunnel the traffic would go out directly.
                let last = at.is_some() && names.len() == 1;
                let mut next = names.clone();
                match at {
                    Some(i) => drop(next.remove(i)),
                    None => next.push(name.clone()),
                }
                let next = Upstream::Tunnels {
                    rotate,
                    names: next,
                };
                self.button(place.id(&format!("use-{name}")), label)
                    .selected(at.is_some())
                    .disabled(busy || last)
                    .when(last, |b| {
                        b.tooltip("Choose another tunnel first, or Direct in the menu")
                    })
                    .on_click(cx.listener(move |app, _, w, cx| {
                        // Keeps the panel open when one is left.
                        app.settings.wg.several = Some(place);
                        app.set_upstream(place, &next, w, cx);
                    }))
            })
            .collect();
        let mode = |id: &str, label: &'static str, on: bool| {
            let next = Upstream::Tunnels {
                names: names.clone(),
                rotate: on,
            };
            self.button(place.id(id), label)
                .selected(names.len() > 1 && rotate == on)
                .disabled(busy || names.len() < 2)
                .on_click(cx.listener(move |app, _, w, cx| app.set_upstream(place, &next, w, cx)))
        };
        Some(
            v_flex()
                .gap_1()
                .p_2()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .child(widgets::label("Tunnels, in order of use", cx))
                .child(h_flex().flex_wrap().gap_1().children(toggles))
                .child(
                    h_flex()
                        .gap_1()
                        .child(mode("failover", "First that works", false))
                        .child(mode("rotate", "Rotate by host", true))
                        .child(widgets::help_text(
                            place.id("mode-help"),
                            "Several tunnels",
                            "First that works: the next tunnel is taken while one is down. Rotate by host: every new host gets the next tunnel. When none works the traffic fails; it never goes out directly.",
                        )),
                ),
        )
    }

    /// kaged's `--upstream`, which an empty upstream proxy means.
    pub(super) fn cli_upstream(&self) -> Option<&str> {
        let net = self.settings.net.net.as_ref()?;
        net.upstream_cli.as_deref().filter(|u| !u.is_empty())
    }

    /// Settings › Connections: the stored tunnels and the add form.
    pub(super) fn tunnels_section(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let wg = &self.settings.wg;
        let ready = cx.global::<Shared>().api.is_some();
        let busy = wg.form_task.is_some() || wg.rm_task.is_some();
        let fixed = |w: f32| div().w(px(w)).flex_none().truncate();
        let grow = |w: f32| div().flex_1().min_w(px(w)).truncate();
        let header = h_flex()
            .min_h(px(28.))
            .gap_2()
            .border_b_1()
            .border_color(t.border)
            .typeset(CAPTION)
            .text_color(t.muted_foreground)
            .child(grow(80.).child("Name"))
            .child(grow(130.).child("Endpoint"))
            .child(fixed(84.).child("State"))
            .child(fixed(88.).child("Handshake"))
            .child(fixed(150.).child("Received / sent"))
            .child(self.row_actions(1));
        let rows = wg.tunnels().unwrap_or_default().iter().map(|tunnel| {
            let tip = match (tunnel.state, tunnel.connections) {
                (TunnelState::Idle, _) => "Connects when traffic needs it".to_owned(),
                (_, 1) => "1 open connection".to_owned(),
                (_, n) => format!("{n} open connections"),
            };
            let id = |what: &str| ElementId::Name(format!("wg-{what}-{}", tunnel.name).into());
            let (replace, remove) = (tunnel.name.clone(), tunnel.name.clone());
            v_flex()
                .border_b_1()
                .border_color(t.border)
                .child(
                    h_flex()
                        .min_h(px(28.))
                        .gap_2()
                        .child(
                            grow(80.)
                                .font_family(t.mono_font_family.clone())
                                .child(tunnel.name.clone()),
                        )
                        .child(
                            grow(130.)
                                .font_family(t.mono_font_family.clone())
                                .child(tunnel.endpoint.clone()),
                        )
                        .child(
                            fixed(84.)
                                .id(id("state"))
                                .text_color(tunnel.state.color(cx))
                                .child(tunnel.state.label())
                                .tooltip(move |w, cx| Tooltip::new(tip.clone()).build(w, cx)),
                        )
                        .child(fixed(88.).child(ago(tunnel.last_handshake_secs)))
                        .child(fixed(150.).child(format!(
                            "{} / {}",
                            bytes_text(tunnel.rx_bytes),
                            bytes_text(tunnel.tx_bytes)
                        )))
                        .child(
                            self.row_actions(1)
                                .child(
                                    self.button(id("replace"), "Replace…")
                                        .ghost()
                                        .disabled(busy)
                                        .on_click(cx.listener(move |app, _, w, cx| {
                                            app.settings.wg.open_form(&replace, w, cx);
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    self.button(id("rm"), "Remove")
                                        .ghost()
                                        .danger()
                                        .disabled(busy)
                                        .on_click(cx.listener(move |app, _, _, cx| {
                                            app.settings.wg.confirm_rm = Some(remove.clone());
                                            app.settings.wg.rm_error = None;
                                            cx.notify();
                                        })),
                                ),
                        ),
                )
                .when(!tunnel.error.is_empty(), |el| {
                    el.child(
                        div()
                            .pb_1()
                            .typeset(CAPTION)
                            .text_color(t.danger)
                            .child(tunnel.error.clone()),
                    )
                })
        });
        let empty = match (ready, wg.tunnels()) {
            (false, _) => Some("Open a project to see and add tunnels."),
            (true, None) if wg.list_error.is_none() => Some("Reading the tunnels…"),
            (true, Some([])) => Some(
                "No tunnels. Add one from a wg-quick file, then choose it in Upstream proxy or in a route.",
            ),
            _ => None,
        };
        v_flex()
            .flex_none()
            .gap_1()
            .mb_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::heading("WireGuard tunnels", cx))
                    .child(widgets::help_text(
                        "wg-help",
                        "WireGuard tunnels",
                        "VPN exits for the proxy's traffic, shared by all projects. A tunnel carries only the traffic that Upstream proxy or a route sends through it, and connects when it is first needed. The configs are in ~/.kage/wireguard on the computer that runs kaged. Commands in them, such as PostUp, never run.",
                    ))
                    .child(
                        self.button("wg-add", "Add tunnel…")
                            .disabled(!ready || wg.open)
                            .on_click(cx.listener(|app, _, w, cx| {
                                app.settings.wg.open_form("", w, cx);
                                cx.notify();
                            })),
                    ),
            )
            .child(header)
            .children(rows)
            .when_some(empty, |el, text| el.child(widgets::label(text, cx)))
            .children(
                wg.warnings
                    .iter()
                    .map(|w| widgets::banner(w.clone(), t.warning).mx_0()),
            )
            .when_some(wg.list_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
            .children(self.remove_tunnel_question(cx))
            .when_some(wg.rm_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
            .when(wg.open, |el| el.child(self.tunnel_form(cx)))
    }

    fn remove_tunnel_question(&self, cx: &Context<Self>) -> Option<Div> {
        let wg = &self.settings.wg;
        let name = wg.confirm_rm.clone()?;
        // Settings that could not be read: kaged still refuses a tunnel in use.
        let uses = self
            .settings
            .config
            .as_ref()
            .map(|cfg| uses(cfg, self.cli_upstream(), &name))
            .unwrap_or_default();
        let (title, body) = if uses.is_empty() {
            (
                format!("Remove tunnel “{name}”?"),
                "It is removed from all projects, with its private key. Traffic another project sends through it fails from then on.",
            )
        } else {
            (
                format!("Tunnel “{name}” is used by {}", uses.join(", ")),
                "Choose another upstream there first. Without the tunnel that traffic would fail.",
            )
        };
        let used = !uses.is_empty();
        Some(identity::confirm_box(
            title,
            body,
            self.button("wg-rm-cancel", if used { "Close" } else { "Cancel" })
                .on_click(cx.listener(|app, _, _, cx| {
                    app.settings.wg.confirm_rm = None;
                    cx.notify();
                })),
            self.button("wg-rm-confirm", "Remove")
                .danger()
                .disabled(used || wg.rm_task.is_some() || wg.form_task.is_some())
                .loading(wg.rm_task.is_some())
                .on_click(cx.listener(move |app, _, w, cx| app.remove_tunnel(name.clone(), w, cx))),
            cx,
        ))
    }

    fn tunnel_form(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let wg = &self.settings.wg;
        let busy = wg.form_task.is_some() || wg.rm_task.is_some();
        let label = |text: &'static str| {
            div()
                .w(px(120.))
                .flex_none()
                .child(widgets::label(text, cx))
        };
        v_flex()
            .gap_2()
            .p_3()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .gap_2()
                    .child(label("Name"))
                    .child(
                        div()
                            .flex_1()
                            .max_w(px(260.))
                            .child(self.input(&wg.name, "Tunnel name").disabled(busy)),
                    )
                    .child(
                        self.button("wg-file", "Read from file…")
                            .disabled(busy)
                            .on_click(cx.listener(|app, _, w, cx| app.read_tunnel_file(w, cx))),
                    ),
            )
            .child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .child(label("wg-quick config"))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .h(px(180.))
                            .rounded(t.radius)
                            .border_1()
                            .border_color(t.border)
                            .bg(self.metrics.input_bg)
                            .overflow_hidden()
                            .child(
                                Editor::new(&wg.conf)
                                    .bordered(false)
                                    .disabled(busy)
                                    .aria_label("wg-quick config")
                                    .h(relative(1.)),
                            ),
                    ),
            )
            .child(
                div()
                    .typeset(CAPTION)
                    .text_color(t.muted_foreground)
                    .child("All projects share the tunnel. Once stored, Kage never shows the private key again. Give each program its own config: two that share one disconnect each other."),
            )
            .when_some(wg.form_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
            .map(|el| match wg.confirm_replace.clone() {
                Some(name) => el.child(identity::confirm_box(
                    format!("Replace tunnel “{name}”?"),
                    "The stored config and its private key are overwritten for all projects. Open connections through the tunnel end.",
                    self.button("wg-replace-cancel", "Cancel")
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.settings.wg.confirm_replace = None;
                            cx.notify();
                        })),
                    self.button("wg-replace-confirm", "Replace")
                        .danger()
                        .disabled(busy)
                        .on_click(
                            cx.listener(|app, _, w, cx| app.save_tunnel(IfStored::Replace, w, cx)),
                        ),
                    cx,
                )),
                None => el.child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1())
                        .child(
                            self.button("wg-cancel", "Cancel")
                                .ghost()
                                .on_click(cx.listener(|app, _, w, cx| {
                                    app.settings.wg.close_form(w, cx);
                                    cx.notify();
                                })),
                        )
                        .child(
                            self.button("wg-save", "Add tunnel")
                                .primary()
                                .disabled(busy)
                                .loading(busy)
                                .on_click(
                                    cx.listener(|app, _, w, cx| app.save_tunnel(IfStored::Ask, w, cx)),
                                ),
                        ),
                ),
            })
    }

    /// Opens the devices of the wireguard listener, or closes them.
    pub(super) fn toggle_devices(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.settings.wg.devices.take().is_none() {
            self.open_devices(window, cx);
        }
        cx.notify();
    }

    pub(super) fn open_devices(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.overlay != Some(Overlay::Settings) || self.shown_page(cx) != Some(Page::Proxy) {
            return;
        }
        self.settings.wg.devices = Some(DevicePanel::default());
        self.load_devices(window, cx);
    }

    fn load_devices(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(panel) = &mut self.settings.wg.devices else {
            return;
        };
        // On a slow connection a fresh request each tick would discard every reply.
        if panel.task.is_some() {
            return;
        }
        panel.task = Some(shared::request_abortable(
            window,
            cx,
            false,
            "listen.devices",
            json!({}),
            |app: &mut Self, r: Result<DeviceList, String>, _, _| {
                let Some(panel) = &mut app.settings.wg.devices else {
                    return;
                };
                panel.task = None;
                match r {
                    Ok(list) => {
                        if panel
                            .list
                            .as_ref()
                            .is_some_and(|old| old.meta.endpoint != list.meta.endpoint)
                        {
                            panel.shown = None;
                            panel.copied = false;
                        }
                        panel.list = Some(list);
                        panel.error = None;
                    }
                    Err(e) => panel.error = Some(e),
                }
            },
        ));
    }

    /// Reads the config of `device` to copy it, or to show it with its QR code.
    fn reveal_device(
        &mut self,
        device: String,
        reveal: Reveal,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let task = shared::request(
            window,
            cx,
            true,
            "listen.devices",
            json!({"reveal": true}),
            move |app: &mut Self, r: Result<DeviceList, String>, window, cx| {
                if app.overlay != Some(Overlay::Settings) || app.shown_page(cx) != Some(Page::Proxy)
                {
                    app.settings.wg.close_devices();
                    return;
                }
                let Some(panel) = &mut app.settings.wg.devices else {
                    return;
                };
                panel.reveal = None;
                let conf = r.and_then(|list| {
                    let found = list.items.into_iter().find(|d| d.name == device);
                    found
                        .map(|d| d.conf)
                        .ok_or_else(|| format!("The listener has no device {device} any more."))
                });
                match conf {
                    Ok(conf) if reveal == Reveal::Copy => {
                        cx.write_to_clipboard(ClipboardItem::new_string(conf));
                        panel.copied = true;
                    }
                    Ok(conf) => {
                        let qr = Qr::new(&conf);
                        let state = cx.new(|cx| EditorState::new(window, cx).soft_wrap(false));
                        state.update(cx, |s, cx| s.set_value(conf, window, cx));
                        panel.shown = Some(ShownDevice {
                            name: device,
                            conf: state,
                            qr,
                        });
                    }
                    Err(e) => panel.reveal_error = Some(e),
                }
            },
        );
        if let Some(panel) = &mut self.settings.wg.devices {
            panel.copied = false;
            panel.reveal_error = None;
            panel.reveal = Some(task);
        }
        cx.notify();
    }

    /// The open device panel: how to connect each device, and whether it is.
    pub(super) fn devices_panel(&self, cx: &Context<Self>) -> Option<Div> {
        let t = cx.theme();
        let panel = self.settings.wg.devices.as_ref()?;
        let list = panel.list.as_ref();
        let busy = panel.reveal.is_some();
        let rows = list.into_iter().flat_map(|l| &l.items).map(|d| {
            let id = |what: &str| ElementId::Name(format!("wg-device-{what}-{}", d.name).into());
            let (shown_name, copied_name) = (d.name.clone(), d.name.clone());
            let shown = panel.shown.as_ref().is_some_and(|s| s.name == d.name);
            let state = match d.last_handshake_secs {
                None => "has not connected yet".to_owned(),
                Some(_) => format!(
                    "last handshake {} · {} received, {} sent",
                    ago(d.last_handshake_secs),
                    bytes_text(d.rx_bytes),
                    bytes_text(d.tx_bytes)
                ),
            };
            h_flex()
                .gap_2()
                .child(
                    div()
                        .flex_none()
                        .font_family(t.mono_font_family.clone())
                        .child(d.name.clone()),
                )
                .child(div().flex_1().min_w_0().truncate().child(state))
                .child(
                    self.button(
                        id("show"),
                        if shown {
                            "Hide"
                        } else {
                            "Show QR code and config"
                        },
                    )
                    .disabled(busy)
                    .tooltip("Includes the device's private key")
                    .on_click(cx.listener(move |app, _, w, cx| {
                        if shown {
                            if let Some(panel) = &mut app.settings.wg.devices {
                                panel.shown = None;
                            }
                            cx.notify();
                        } else {
                            app.reveal_device(shown_name.clone(), Reveal::Show, w, cx);
                        }
                    })),
                )
                .child(
                    self.button(
                        id("copy"),
                        if panel.copied {
                            "Copied"
                        } else {
                            "Copy config"
                        },
                    )
                    .disabled(busy)
                    .tooltip("Includes the device's private key")
                    .on_click(cx.listener(move |app, _, w, cx| {
                        app.reveal_device(copied_name.clone(), Reveal::Copy, w, cx)
                    })),
                )
        });
        let shown = panel.shown.as_ref().map(|s| {
            h_flex()
                .items_start()
                .gap_3()
                .child(match &s.qr {
                    Some(qr) => qr.view().into_any_element(),
                    None => widgets::label("The config is too long for a QR code.", cx)
                        .into_any_element(),
                })
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h(px(260.))
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.border)
                        .overflow_hidden()
                        .child(
                            Editor::new(&s.conf)
                                .bordered(false)
                                .readonly(true)
                                .aria_label("Device config")
                                .h(relative(1.)),
                        ),
                )
        });
        let steps = match list.map(|l| l.meta.endpoint.as_str()) {
            Some(endpoint) => format!(
                "Scan the QR code or import the config in the device's WireGuard app and turn the tunnel on, then open http://10.66.0.1/ on the device to install the CA certificate. The device dials {endpoint}; if it cannot reach that address, edit the listener and set Devices dial."
            ),
            None if panel.error.is_none() => "Reading the devices…".to_owned(),
            None => String::new(),
        };
        Some(
            v_flex()
                .gap_2()
                .p_3()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::heading("WireGuard devices", cx))
                        .child(div().flex_1())
                        .child(
                            self.button("wg-devices-close", "Close")
                                .ghost()
                                .on_click(cx.listener(|app, _, w, cx| app.toggle_devices(w, cx))),
                        ),
                )
                .child(
                    div()
                        .typeset(CAPTION)
                        .text_color(t.muted_foreground)
                        .child(steps),
                )
                .children(rows)
                .when_some(shown, |el, shown| el.child(shown))
                .when_some(panel.error.clone(), |el, e| {
                    el.child(widgets::banner(e, t.danger).mx_0())
                })
                .when_some(panel.reveal_error.clone(), |el, e| {
                    el.child(widgets::banner(e, t.danger).mx_0())
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::TestAppContext;
    use gpui_kit::test::TestWindowExt;
    use std::prelude::v1::test;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PSK: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn tunnels(names: &[&str], rotate: bool) -> Upstream {
        Upstream::Tunnels {
            names: names.iter().map(|n| (*n).to_owned()).collect(),
            rotate,
        }
    }

    fn stored() -> Vec<Tunnel> {
        let list = json!({"items": [
            {"name": "jp", "endpoint": "192.0.2.2:51820", "state": "down", "last_handshake_secs": null, "rx_bytes": 0, "tx_bytes": 0, "connections": 0, "error": "no answer"},
            {"name": "us", "endpoint": "192.0.2.1:51820", "state": "up", "last_handshake_secs": 5, "rx_bytes": 2048, "tx_bytes": 10, "connections": 2, "error": ""},
            {"name": "xx", "state": "resting"},
        ], "meta": {"total": 3, "warnings": ["WireGuard config /home/u/.kage/wireguard/half.conf: no [Peer]"]}});
        let list: TunnelList = serde_json::from_value(list).unwrap();
        assert!(list.holds("us") && list.holds("half") && !list.holds("alf"));
        list.items
    }

    #[test]
    fn every_form_of_upstream_is_read_and_written_back() {
        let url = |u: &str| Upstream::Url(u.to_owned());
        for (text, want) in [
            ("http://127.0.0.1:3128", url("http://127.0.0.1:3128")),
            ("https://u:p@proxy:443", url("https://u:p@proxy:443")),
            ("socks5h://127.0.0.1:9050", url("socks5h://127.0.0.1:9050")),
            ("socks4a://h:1", url("socks4a://h:1")),
            ("wireguard://us", tunnels(&["us"], false)),
            ("wireguard://jp,us", tunnels(&["jp", "us"], false)),
            (
                "wireguard://us,jp?mode=rotate",
                tunnels(&["us", "jp"], true),
            ),
        ] {
            let upstream = Upstream::parse(text);
            assert_eq!(upstream, want, "{text}");
            for place in [Place::Upstream, Place::Route] {
                assert_eq!(upstream.text(place), text);
            }
        }
        // Other spellings of the same.
        for (text, want) in [
            (" WireGuard://us/ ", tunnels(&["us"], false)),
            (
                "wireguard://us,jp?mode=failover",
                tunnels(&["us", "jp"], false),
            ),
            ("wireguard://us?mode=rotate", tunnels(&["us"], true)),
            ("", Upstream::Direct),
            (" Direct ", Upstream::Direct),
        ] {
            assert_eq!(Upstream::parse(text), want, "{text}");
        }
        assert_eq!(Upstream::Direct.text(Place::Upstream), "");
        assert_eq!(Upstream::Direct.text(Place::Route), "direct");
        // What kaged refuses stays as typed, for its error to explain.
        for text in [
            "wireguard://",
            "wireguard://US",
            "wireguard://us,",
            "wireguard://us,us",
            "wireguard://us:51820",
            "wireguard://us?mode=random",
            "wireguard://us?mode=rotate&x=1",
            "wireguard:us",
            "us",
        ] {
            assert_eq!(Upstream::parse(text), url(text), "{text}");
        }
    }

    #[test]
    fn editing_tunnel_members_preserves_manual_mode_and_order() {
        let mut raw = "WireGuard://jp/?mode=rotate".to_owned();
        for (names, expected) in [
            (vec!["jp", "us"], "WireGuard://jp,us/?mode=rotate"),
            (vec!["us"], "WireGuard://us/?mode=rotate"),
            (vec!["us", "jp"], "WireGuard://us,jp/?mode=rotate"),
        ] {
            let Upstream::Tunnels { rotate, .. } = Upstream::parse(&raw) else {
                panic!("not a tunnel");
            };
            assert!(rotate);
            raw = tunnels(&names, rotate).picked_text(Place::Upstream, &raw);
            assert_eq!(raw, expected);
        }
        assert_eq!(
            tunnels(&["us", "jp"], false).picked_text(Place::Route, "wireguard://us?mode=failover"),
            "wireguard://us,jp?mode=failover"
        );
    }

    #[test]
    fn lists_show_tunnels_with_their_state_and_no_password() {
        let stored = stored();
        let label = |text: &str, tunnels| UpstreamLabel::new(&Upstream::parse(text), tunnels);
        for (text, shown, broken) in [
            ("direct", "Direct", false),
            ("wireguard://us", "us (up)", false),
            ("wireguard://xx", "xx (unknown)", false),
            (
                "wireguard://us,jp",
                "us (up), jp (down) · first that works",
                true,
            ),
            (
                "wireguard://us,gone?mode=rotate",
                "us (up), gone (not stored) · rotated by host",
                true,
            ),
            (
                "http://bob:s3cr@t@proxy:3128/?a=b:c@d",
                "http://bob:•••@proxy:3128/?a=b:c@d",
                false,
            ),
            ("https:///bob:pass@proxy", "https:///bob:•••@proxy", false),
            ("http:/bob:pass@proxy", "http:/bob:•••@proxy", false),
            ("socks5://bob@proxy", "socks5://bob@proxy", false),
            ("http://proxy:3128", "http://proxy:3128", false),
        ] {
            let got = label(text, Some(&stored));
            assert_eq!((got.text.as_str(), got.broken), (shown, broken));
        }
        let unread = label("wireguard://gone", None);
        assert_eq!((unread.text.as_str(), unread.broken), ("gone", false));
    }

    #[test]
    fn removal_names_what_sends_traffic_through_the_tunnel() {
        let cfg = |upstream: &str| KageConfig {
            effective: json!({"net": {"upstream": upstream, "routes": [
                {"host": "*.jp", "proxy": "wireguard://jp,us"},
                {"host": "*.corp", "proxy": "http://us:3128"},
                {"host": "a.test", "proxy": "wireguard://us"},
            ]}}),
            ..KageConfig::default()
        };
        let routes = ["the route for *.jp", "the route for a.test"];
        assert_eq!(uses(&cfg(""), None, "us"), routes);
        assert_eq!(
            uses(&cfg("wireguard://us"), None, "us")[0],
            "the upstream proxy"
        );
        let cli = Some("wireguard://us,de");
        assert_eq!(uses(&cfg(""), cli, "de"), ["kaged's --upstream"]);
        // The setting replaces the flag.
        assert!(uses(&cfg("http://h:1"), cli, "de").is_empty());
    }

    #[test]
    fn keys_leave_the_screen_and_come_back_for_kaged() {
        let conf = format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.7.0.2/32\n\n[Peer]\r\npresharedkey={PSK} # psk\r\nPublicKey = {PSK}\n"
        );
        let mut keys = Vec::new();
        let shown = hide_keys(&conf, &mut keys).expect("two keys");
        assert!(!shown.contains(KEY));
        assert_eq!(shown.matches(PSK).count(), 1, "the public key stays");
        assert_eq!(show_keys(&shown, &keys), conf);
        assert_eq!(hide_keys(&shown, &mut keys), None, "nothing left to hide");
        // Another key typed in place of a mark.
        let edited = shown.replace(&key_mark(0), PSK);
        let shown = hide_keys(&edited, &mut keys).expect("one key");
        assert_eq!(show_keys(&shown, &keys), conf.replace(KEY, PSK));
        let damaged = format!("# PrivateKey = {KEY}\nPresharedKey={PSK}; old key\n");
        let shown = hide_keys(&damaged, &mut keys).expect("complete keys on invalid lines");
        assert!(!shown.contains(KEY) && !shown.contains(PSK));
        assert_eq!(show_keys(&shown, &keys), damaged);
        for incomplete in [&KEY[..43], "secret", ""] {
            let line = format!("PrivateKey = {incomplete}");
            assert_eq!(hide_keys(&line, &mut keys), None, "{incomplete}");
        }
    }

    #[test]
    fn a_file_name_makes_a_tunnel_name() {
        for (stem, name) in [
            ("wg0", "wg0"),
            ("Mullvad SE (Malmö)", "mullvad-se--malm--"),
            ("-us.west_1", "us.west_1"),
            ("日本", ""),
        ] {
            assert_eq!(tunnel_name(stem), name);
            assert!(name.is_empty() || valid_tunnel_name(name));
        }
        assert!(valid_tunnel_name(&tunnel_name(&"a".repeat(80))));
    }

    #[test]
    fn a_device_config_fits_a_qr_code() {
        let conf = format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\nMTU = 1420\n\n[Peer]\nPublicKey = {PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = a-rather-long-host-name.corp.example.com:51820\nPersistentKeepalive = 25\n"
        );
        let qr = Qr::new(&conf).expect("fits");
        assert_eq!(qr.dark.len(), qr.width * qr.width);
        assert!(qr.width <= 77, "{} modules are too fine to scan", qr.width);
        assert!(Qr::new(&"x".repeat(4000)).is_none());
    }

    #[test]
    fn traffic_and_times_are_short() {
        for (n, text) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1536, "1.5 KiB"),
            (1024 * 1024 - 1, "1.0 MiB"),
            (5 << 30, "5.0 GiB"),
        ] {
            assert_eq!(bytes_text(n), text);
        }
        assert_eq!(ago(None), "—");
        assert_eq!(ago(Some(119)), "119 s ago");
        assert_eq!(ago(Some(600)), "10 min ago");
        assert_eq!(ago(Some(7200)), "2 h ago");
    }

    fn startup() -> Startup {
        Startup {
            store: Store::load(None),
            dir: None,
            projects: None,
            env: remote::Env::at(Path::new("/nonexistent")).into(),
            custom: None,
            project: None,
        }
    }

    #[gpui_kit::test]
    async fn a_failed_save_stops_the_queue_and_keeps_the_upstream_draft(cx: &mut TestAppContext) {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| Desktop::new(handle, startup(), window, cx))
                })
            })
            .await
            .expect("open test window");
        let draft = "http://bob:a%40b@proxy:3128/?b=2&a=1";
        cx.update_window(window, |_, w, cx| {
            desktop.update(cx, |app, cx| {
                app.show(Overlay::Settings, w, cx);
                app.settings.config = Some(KageConfig::default());
                fill(app.upstream_input(Place::Upstream).unwrap(), draft, w, cx);
                app.commit_field("net.upstream", false, w, cx);
                // Offline, this reload would replace the save error with "Open a project".
                app.load_config(w, cx);
            });
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, w, cx| {
            desktop.update(cx, |app, cx| {
                assert_eq!(app.upstream_text(Place::Upstream, cx), draft);
                assert_eq!(
                    app.settings.config_error.as_deref(),
                    Some("Not connected to kaged")
                );
                app.load_config(w, cx);
                assert!(
                    app.settings
                        .config_error
                        .as_deref()
                        .unwrap()
                        .starts_with("Open a project")
                );
            });
        })
        .unwrap();
    }

    #[gpui_kit::test]
    async fn the_route_picker_writes_the_upstream_and_pasted_keys_are_hidden(
        cx: &mut TestAppContext,
    ) {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let handle = runtime.handle().clone();
        cx.update(gpui_kit::init);
        let (window, desktop) = cx
            .update(|cx| {
                cx.set_reduce_motion(true);
                gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
                    cx.new(|cx| {
                        let mut app = Desktop::new(handle, startup(), window, cx);
                        app.show(Overlay::Settings, window, cx);
                        app.settings.page = Page::Connections;
                        app.settings.config = Some(KageConfig::default());
                        app.settings.wg.tunnels = Some(stored());
                        app
                    })
                })
            })
            .await
            .expect("open test window");
        cx.simulate_window_resize(window, size(px(1200.), px(900.)));
        let route = |cx: &mut TestAppContext| {
            cx.update(|cx| desktop.read(cx).upstream_text(Place::Route, cx))
        };
        let click = |id: &'static str, cx: &mut TestAppContext| {
            cx.update_window(window, |_, window, cx| {
                window.render_frame(cx);
                // A control out of view takes no clicks.
                let middle = px(450.);
                let down = middle - window.find(id).bounds().center().y;
                let scroll = ScrollEvent {
                    position: point(px(700.), middle),
                    delta: ScrollDelta::Pixels(point(px(0.), down)),
                    ..ScrollEvent::default()
                };
                window.dispatch_event(PlatformInput::Scroll(scroll), cx);
                window.render_frame(cx);
                window.click(id, cx);
            })
            .expect("click");
            cx.run_until_parked();
        };
        let pick = |keys: &'static [&'static str], cx: &mut TestAppContext| {
            click("route-picker", cx);
            for key in keys {
                cx.update_window(window, |_, window, cx| window.press(key, cx))
                    .expect("press");
            }
            cx.run_until_parked();
        };
        // The menu opens on the checked item.
        click("route-add", cx);
        assert_eq!(route(cx), "");
        pick(&["down", "enter"], cx);
        assert_eq!(route(cx), "direct");
        pick(&["down", "down", "enter"], cx);
        assert_eq!(route(cx), "wireguard://us");
        // Several tunnels: the panel opens, and the last tunnel cannot be taken out.
        pick(&["down", "down", "enter"], cx);
        click("route-use-us", cx);
        assert_eq!(route(cx), "wireguard://us", "the only tunnel stays");
        click("route-use-jp", cx);
        assert_eq!(route(cx), "wireguard://us,jp");
        click("route-rotate", cx);
        assert_eq!(route(cx), "wireguard://us,jp?mode=rotate");
        click("route-use-us", cx);
        assert_eq!(route(cx), "wireguard://jp?mode=rotate");
        // A URL is typed over the value, which stays until then.
        pick(&["down", "down", "down", "down", "enter"], cx);
        assert_eq!(route(cx), "wireguard://jp?mode=rotate");
        let url = "http://u:p%40ss@proxy:3128/?b=2&a=1";
        cx.update_window(window, |_, window, cx| window.input(url, cx))
            .expect("type");
        assert_eq!(route(cx), url);
        pick(&["enter"], cx);
        assert_eq!(route(cx), url);

        click("wg-replace-us", cx);
        cx.update_window(window, |_, window, cx| {
            window.input("[Interface]\nPrivateKey = ", cx);
            window.input(KEY, cx);
            window.input("\nMTU = 1420", cx);
        })
        .expect("type a config");
        cx.run_until_parked();
        cx.update(|cx| {
            let wg = &desktop.read(cx).settings.wg;
            let shown = wg.conf.read(cx).value();
            assert!(!shown.contains(KEY), "{shown}");
            let conf = show_keys(&shown, &wg.keys);
            assert!(conf.contains(&format!("PrivateKey = {KEY}\n")), "{conf}");
            assert!(
                conf.ends_with("MTU = 1420"),
                "typing goes on after the key: {conf}"
            );
        });
        cx.update_window(window, |_, w, cx| {
            desktop.update(cx, |app, cx| {
                let wg = &mut app.settings.wg;
                wg.confirm_replace = Some("us".into());
                wg.name.update(cx, |s, cx| {
                    s.focus(w, cx);
                    s.select_all(w, cx);
                });
            });
            w.input("jp", cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, w, cx| {
            desktop.update(cx, |app, cx| {
                let wg = &app.settings.wg;
                assert_eq!(wg.name.read(cx).value().as_ref(), "jp");
                assert!(
                    wg.confirm_replace.is_none(),
                    "the approval was for us, not jp"
                );
                app.settings.wg.reconnect();
                let wg = &app.settings.wg;
                assert!(wg.open && show_keys(&wg.conf.read(cx).value(), &wg.keys).contains(KEY));
                app.settings.clear_project(w, cx);
                let wg = &app.settings.wg;
                assert!(wg.conf.read(cx).value().is_empty() && wg.keys.is_empty());
                assert!(app.upstream_text(Place::Route, cx).is_empty());
            });
        })
        .unwrap();
    }
}

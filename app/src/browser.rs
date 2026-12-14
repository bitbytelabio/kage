//! Browser: the project's ShardX browser profiles (fingerprint, state, default), ShardBrowser
//! style, and "Open browser".

use gpui::{
    base::SelectableText,
    component::{
        ActiveTheme, Disableable, Icon, IconName, Selectable, Sizable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    events, field, fill,
    grid::{self, Grid, GridRow},
    highlight, live,
    shared::{self, Debounce, Items, ToolEvent},
    shell::dot,
    theme::{TITLE, Typeset},
    widgets,
};

/// The profile "Open browser" starts unless another one is the default; created on first use.
pub(super) const BROWSER_PROFILE: &str = "desktop";
/// The OS a new default profile claims: the host's.
const DEFAULT_PLATFORM: &str = by_os!("macOS", "Linux");
const OSES: [&str; 4] = ["macOS", "Windows", "Linux", "Android"];
/// The detail pane's sections; all but Overview need a running profile.
const SECTIONS: [&str; 6] = [
    "Overview",
    "Cookies",
    "Storage",
    "Console",
    "Screenshot",
    "WebAuthn",
];
const COOKIE_COLS: [(&str, f32); 8] = [
    ("Name", 130.),
    ("Domain", 140.),
    ("Path", 70.),
    ("Value", 180.),
    ("Secure", 60.),
    ("HttpOnly", 70.),
    ("SameSite", 70.),
    ("Expires", 150.),
];

/// The scheme and authority of `url` (`https://a.test`), or `""`.
fn origin_of(url: &str) -> String {
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if !matches!(scheme, "http" | "https") || authority.is_empty() {
        return String::new();
    }
    format!("{scheme}://{authority}")
}

/// The grid cells of a CDP cookie.
fn cookie_cells(c: &Value) -> [String; 8] {
    let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
    let yes = |k: &str| {
        if c[k].as_bool() == Some(true) {
            "✓"
        } else {
            ""
        }
        .to_owned()
    };
    let expires = match c["expires"].as_f64() {
        Some(e) if e > 0. => events::local_time(e as i64, "%b %-d %Y %H:%M"),
        _ => "Session".to_owned(),
    };
    [
        s("name"),
        s("domain"),
        s("path"),
        s("value"),
        yes("secure"),
        yes("httpOnly"),
        s("sameSite"),
        expires,
    ]
}

/// A `browser.ls` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Profile {
    name: String,
    state: String,
    pid: Option<i64>,
    account: String,
    tag: String,
    headless: bool,
    /// Empty for legacy profiles made from a random template.
    template: String,
    created: i64,
    fp: Option<Fp>,
}

impl Profile {
    fn running(&self) -> bool {
        self.state == "running"
    }
}

/// What a profile's fingerprint claims.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Fp {
    platform: String,
    mobile: bool,
    ua: String,
    screen: String,
}

/// A `browser.templates` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Template {
    template: String,
    platform: String,
    screen: String,
}

/// The New profile form.
struct Form {
    os: usize,
    /// 0 = a random template of `os`, else the index into its templates plus one.
    device: usize,
    headed: bool,
    /// 0 = no vault account, else the index into `accounts` plus one.
    account: usize,
}

fn type_label(fp: Option<&Fp>) -> &'static str {
    match fp {
        Some(f) if f.mobile => "Mobile",
        Some(_) => "Desktop",
        None => "—",
    }
}

/// The Event log line for a `browser.start` reply.
fn started_line(name: &str, started: &Value, tagged: bool) -> String {
    let mut line = format!("Browser profile {name} running (pid {})", started["pid"]);
    if tagged {
        line.push_str(&format!(", traffic tagged profile-{name}"));
    }
    if let Some(hint) = started["hint"].as_str() {
        line.push_str(&format!(" · {hint}"));
    }
    line
}

pub(super) struct BrowserView {
    profiles: Vec<Profile>,
    table: Entity<TableState<Grid>>,
    /// The selected profile's name.
    selected: Option<String>,
    /// Profile name created by `create()`, picked once the follow-up `refresh()` arrives.
    pending_select: Option<String>,
    /// The profile "Open browser" starts.
    default: String,
    templates: Vec<Template>,
    templates_task: Option<Task<()>>,
    templates_error: Option<String>,
    list_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
    open_task: Option<Task<()>>,
    /// The profile being opened by "Open browser".
    opening: Option<String>,
    error: Option<String>,
    /// Why the last `browser.ls` failed; cleared by the next successful one.
    list_error: Option<String>,
    /// The profile whose deletion waits for confirmation.
    confirm_delete: Option<String>,
    url: Entity<InputState>,
    form_name: Entity<InputState>,
    form: Option<Form>,
    debounce: Debounce,
    /// The detail section shown (`SECTIONS`).
    section: usize,
    /// Vault accounts the New profile form can link (`account.ls`).
    accounts: Vec<String>,
    accounts_task: Option<Task<()>>,
    /// The passkeys of the selected profile's linked account (WebAuthn section).
    passkeys: Vec<Value>,
    passkeys_task: Option<Task<()>>,
    /// The call of a section (cookies, storage, console, screenshot, WebAuthn).
    inspect_task: Option<Task<()>>,
    inspect_error: Option<String>,
    cookie_domain: Entity<InputState>,
    cookie_reveal: bool,
    cookie_table: Entity<TableState<Grid>>,
    cookies_loaded: bool,
    cookie_import: Option<Entity<EditorState>>,
    storage_origin: Entity<InputState>,
    storage_reveal: bool,
    storage_local: Entity<EditorState>,
    storage_session: Entity<EditorState>,
    js: Entity<EditorState>,
    cdp_method: Entity<InputState>,
    cdp_params: Entity<EditorState>,
    cdp_page: bool,
    console_out: Entity<EditorState>,
    shot_full: bool,
    shot: Option<String>,
    webauthn: [bool; 3],
    webauthn_reply: Option<Value>,
    /// The Engine… card: `browser.engine_check`, and the install options.
    engine: Option<Value>,
    engine_open: bool,
    /// Explicit per-click override for the Widevine checkbox (`None` follows `config.browser.widevine`).
    engine_widevine: Option<bool>,
    /// `config.browser.widevine` last observed from the daemon, used as the default checkbox state.
    config_widevine: bool,
    engine_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

/// A read-only JSON editor box.
fn json_editor(window: &mut Window, cx: &mut App) -> Entity<EditorState> {
    cx.new(|cx| {
        let mut e = EditorState::new(window, cx)
            .line_number(false)
            .soft_wrap(true);
        highlight::install(&mut e, "json", cx);
        e
    })
}

impl EventEmitter<ToolEvent> for BrowserView {}

impl BrowserView {
    pub(super) fn new(default: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("Default", 64.),
                ("Name", 160.),
                ("Device", 200.),
                ("OS", 90.),
                ("Type", 80.),
                ("Screen", 100.),
                ("State", 90.),
                ("PID", 70.),
                ("Account", 120.),
                ("Created", 150.),
            ]),
            window,
            cx,
        );
        let url = field("https://…", window, cx);
        let form_name = field("Profile name", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                    && let Some(p) = view.profiles.get(key)
                    // A rebuild re-selects the current row (and may emit SelectRow): not a pick.
                    && view.selected.as_ref() != Some(&p.name)
                {
                    view.selected = Some(p.name.clone());
                    view.form = None;
                    view.confirm_delete = None;
                    view.clear_inspect(window, cx);
                    if SECTIONS.get(view.section) == Some(&"WebAuthn") {
                        view.load_passkeys(window, cx);
                    }
                    cx.notify();
                }
            }),
            cx.subscribe_in(&url, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.open_url(window, cx);
                }
            }),
            cx.subscribe_in(&form_name, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.create(window, cx);
                }
            }),
        ];
        Self {
            profiles: Vec::new(),
            table,
            selected: None,
            pending_select: None,
            default,
            templates: Vec::new(),
            templates_task: None,
            templates_error: None,
            list_task: None,
            action_task: None,
            open_task: None,
            opening: None,
            error: None,
            list_error: None,
            confirm_delete: None,
            url,
            form_name,
            form: None,
            debounce: Debounce::default(),
            section: 0,
            accounts: Vec::new(),
            accounts_task: None,
            passkeys: Vec::new(),
            passkeys_task: None,
            inspect_task: None,
            inspect_error: None,
            cookie_domain: field("Domain (optional)", window, cx),
            cookie_reveal: false,
            cookie_table: grid::state(Grid::new(&COOKIE_COLS), window, cx),
            cookies_loaded: false,
            cookie_import: None,
            storage_origin: field("https://app.example", window, cx),
            storage_reveal: false,
            storage_local: json_editor(window, cx),
            storage_session: json_editor(window, cx),
            js: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(false)
                    .soft_wrap(true)
                    .placeholder("document.title")
            }),
            cdp_method: field("Method, e.g. Page.getFrameTree", window, cx),
            cdp_params: cx.new(|cx| {
                let mut e = EditorState::new(window, cx)
                    .line_number(false)
                    .soft_wrap(true)
                    .placeholder("{}");
                highlight::install(&mut e, "json", cx);
                e
            }),
            cdp_page: false,
            console_out: json_editor(window, cx),
            shot_full: false,
            shot: None,
            webauthn: [false; 3],
            webauthn_reply: None,
            engine: None,
            engine_open: false,
            engine_widevine: None,
            config_widevine: false,
            engine_task: None,
            _subscriptions: subscriptions,
        }
    }

    /// Drops what the sections showed for the previous profile.
    fn clear_inspect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.inspect_task = None;
        self.inspect_error = None;
        self.cookies_loaded = false;
        self.cookie_import = None;
        self.cookie_reveal = false;
        self.storage_reveal = false;
        self.shot = None;
        self.webauthn_reply = None;
        self.webauthn = [false; 3];
        self.passkeys.clear();
        self.passkeys_task = None;
        self.cookie_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(Vec::new());
            cx.notify();
        });
        for e in [
            &self.storage_local,
            &self.storage_session,
            &self.console_out,
        ] {
            e.update(cx, |e, cx| e.set_value("", window, cx));
        }
    }

    /// Runs a section call on the selected profile (`name` is added to `args`).
    fn inspect<T: serde::de::DeserializeOwned + Send + 'static>(
        &mut self,
        f: &'static str,
        rw: bool,
        mut args: Value,
        done: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(name) = self.selected.clone() else {
            return;
        };
        args["name"] = json!(name);
        self.inspect_error = None;
        self.inspect_task = Some(shared::request(
            window,
            cx,
            rw,
            f,
            args,
            move |view: &mut Self, result: Result<T, String>, window, cx| {
                view.inspect_task = None;
                match result {
                    Ok(v) => done(view, v, window, cx),
                    Err(e) => view.inspect_error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn load_cookies(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut args = json!({"reveal": self.cookie_reveal});
        let domain = self.cookie_domain.read(cx).value().trim().to_owned();
        if !domain.is_empty() {
            args["domain"] = json!(domain);
        }
        // A reveal is audited: the read-write session.
        let rw = self.cookie_reveal;
        self.inspect(
            "browser.cookies",
            rw,
            args,
            |view: &mut Self, v: Items<Value>, _, cx| {
                let rows: Vec<GridRow> = v
                    .items
                    .iter()
                    .enumerate()
                    .map(|(i, c)| GridRow::new(i, cookie_cells(c)))
                    .collect();
                view.cookies_loaded = true;
                view.cookie_table.update(cx, |t, cx| {
                    t.delegate_mut().set_rows(rows);
                    cx.notify();
                });
            },
            window,
            cx,
        );
    }

    fn import_cookies(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = &self.cookie_import else {
            return;
        };
        let cookies = match serde_json::from_str::<Value>(&editor.read(cx).value()) {
            Ok(v @ Value::Array(_)) => v,
            Ok(_) => {
                self.inspect_error =
                    Some("Cookies: a JSON array of CDP CookieParam objects.".into());
                cx.notify();
                return;
            }
            Err(e) => {
                self.inspect_error = Some(format!("Cookies JSON: {e}"));
                cx.notify();
                return;
            }
        };
        self.inspect(
            "browser.set_cookies",
            true,
            json!({"cookies": cookies}),
            |view: &mut Self, _: Value, window, cx| {
                view.cookie_import = None;
                view.load_cookies(window, cx);
            },
            window,
            cx,
        );
    }

    fn load_storage(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let origin = match self.storage_origin.read(cx).value().trim() {
            "" => origin_of(&self.url.read(cx).value()),
            o => o.to_owned(),
        };
        if origin.is_empty() {
            self.inspect_error = Some("Enter the origin, like https://app.example.".into());
            cx.notify();
            return;
        }
        let rw = self.storage_reveal;
        self.inspect(
            "browser.storage",
            rw,
            json!({"origin": origin, "reveal": self.storage_reveal}),
            |view: &mut Self, v: Value, window, cx| {
                let pretty = |x: &Value| serde_json::to_string_pretty(x).unwrap_or_default();
                let (local, session) = (pretty(&v["local"]), pretty(&v["session"]));
                view.storage_local
                    .update(cx, |e, cx| e.set_value(local, window, cx));
                view.storage_session
                    .update(cx, |e, cx| e.set_value(session, window, cx));
            },
            window,
            cx,
        );
    }

    fn show_output(&mut self, v: &Value, window: &mut Window, cx: &mut Context<Self>) {
        let text = serde_json::to_string_pretty(v).unwrap_or_default();
        self.console_out
            .update(cx, |e, cx| e.set_value(text, window, cx));
    }

    fn run_js(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let js = self.js.read(cx).value().trim().to_owned();
        if js.is_empty() {
            return;
        }
        self.inspect(
            "browser.eval",
            true,
            json!({"js": js}),
            |view: &mut Self, v: Value, window, cx| view.show_output(&v["value"], window, cx),
            window,
            cx,
        );
    }

    fn run_cdp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let method = self.cdp_method.read(cx).value().trim().to_owned();
        if method.is_empty() {
            self.inspect_error = Some("Enter a CDP method like Page.getFrameTree.".into());
            cx.notify();
            return;
        }
        let params = match self.cdp_params.read(cx).value().trim() {
            "" => json!({}),
            text => match serde_json::from_str::<Value>(text) {
                Ok(v @ Value::Object(_)) => v,
                _ => {
                    self.inspect_error = Some("CDP params: a JSON object.".into());
                    cx.notify();
                    return;
                }
            },
        };
        self.inspect(
            "browser.cdp",
            true,
            json!({"method": method, "params": params, "page": self.cdp_page}),
            |view: &mut Self, v: Value, window, cx| view.show_output(&v, window, cx),
            window,
            cx,
        );
    }

    fn screenshot(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.inspect(
            "browser.shot",
            true,
            json!({"full": self.shot_full}),
            |view: &mut Self, v: Value, _, _| {
                view.shot = v["path"].as_str().map(str::to_owned);
            },
            window,
            cx,
        );
    }

    /// The passkeys of the selected profile's linked vault account.
    fn load_passkeys(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.passkeys.clear();
        self.passkeys_task = None;
        let Some(profile) = self.selected.clone() else {
            return;
        };
        let Some(account) = self
            .profiles
            .iter()
            .find(|p| p.name == profile)
            .map(|p| p.account.clone())
            .filter(|a| !a.is_empty())
        else {
            return;
        };
        self.passkeys_task = Some(shared::request(
            window,
            cx,
            false,
            "passkey.ls",
            json!({"account": account}),
            move |view: &mut Self, result: Result<Items<Value>, String>, _, cx| {
                view.passkeys_task = None;
                if view.selected.as_deref() != Some(profile.as_str()) {
                    return;
                }
                if let Ok(list) = result {
                    view.passkeys = list.items;
                }
                cx.notify();
            },
        ));
    }

    fn set_webauthn(&mut self, reset: bool, window: &mut Window, cx: &mut Context<Self>) {
        let [up, uv, sig] = self.webauthn;
        let args = if reset {
            json!({"reset": true})
        } else {
            json!({"bad_up": up, "bad_uv": uv, "bogus_signature": sig})
        };
        self.inspect(
            "browser.webauthn",
            true,
            args,
            move |view: &mut Self, v: Value, _, _| {
                if reset {
                    view.webauthn = [false; 3];
                }
                view.webauthn_reply = Some(v);
            },
            window,
            cx,
        );
    }

    fn engine_check(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.engine_open = true;
        self.engine_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let info: Value =
                    live::call(&mut api, false, "browser.engine_check", json!({})).await?;
                let cfg_widevine = live::call::<Value>(&mut api, false, "config.get", json!({}))
                    .await
                    .ok()
                    .and_then(|v| v.pointer("/browser/widevine").and_then(Value::as_bool));
                Ok((info, cfg_widevine))
            },
            |view: &mut Self, result: Result<(Value, Option<bool>), String>, _, _| {
                view.engine_task = None;
                match result {
                    Ok((v, w)) => {
                        view.engine = Some(v);
                        if let Some(w) = w {
                            view.config_widevine = w;
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn engine_install(&mut self, force: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        let mut args = json!({"force": force});
        if let Some(widevine) = self.engine_widevine {
            args["widevine"] = json!(widevine);
        }
        // Not abortable: a cut download leaves a half-written cache.
        self.engine_task = Some(shared::request(
            window,
            cx,
            true,
            "browser.engine_install",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.engine_task = None;
                match result {
                    Ok(_) => {
                        cx.emit(ToolEvent::Info("Browser engine installed".into()));
                        view.engine_check(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    /// The daemon started or stopped a browser.
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 200, |view: &mut Self, window, cx| {
                view.refresh(window, cx)
            });
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.profiles.clear();
        self.selected = None;
        self.pending_select = None;
        self.templates.clear();
        self.templates_task = None;
        self.templates_error = None;
        self.list_task = None;
        self.action_task = None;
        self.open_task = None;
        self.opening = None;
        self.error = None;
        self.list_error = None;
        self.confirm_delete = None;
        self.form = None;
        self.debounce.cancel();
        self.section = 0;
        self.clear_inspect(window, cx);
        self.cdp_page = false;
        self.shot_full = false;
        self.accounts.clear();
        self.accounts_task = None;
        self.engine = None;
        self.engine_open = false;
        self.engine_widevine = None;
        self.config_widevine = false;
        self.engine_task = None;
        for f in [
            &self.url,
            &self.form_name,
            &self.cookie_domain,
            &self.storage_origin,
            &self.cdp_method,
        ] {
            fill(f, "", window, cx);
        }
        for e in [&self.js, &self.cdp_params] {
            e.update(cx, |e, cx| e.set_value("", window, cx));
        }
        self.rebuild_table(Some(window), cx);
        cx.notify();
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::request(
            window,
            cx,
            false,
            "browser.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<Profile>, String>, window, cx| {
                view.list_task = None;
                match result {
                    Ok(list) => {
                        view.list_error = None;
                        view.profiles = list.items;
                        view.rebuild_table(Some(window), cx);
                    }
                    Err(e) => view.list_error = Some(e),
                }
            },
        ));
    }

    fn rebuild_table(&mut self, window: Option<&mut Window>, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .profiles
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let fp = p.fp.as_ref();
                GridRow::new(
                    i,
                    [
                        if p.name == self.default { "★" } else { "" }.to_owned(),
                        p.name.clone(),
                        if p.template.is_empty() {
                            "random (legacy)".to_owned()
                        } else {
                            p.template.clone()
                        },
                        fp.map_or_else(|| "—".to_owned(), |f| f.platform.clone()),
                        type_label(fp).to_owned(),
                        fp.map(|f| f.screen.clone()).unwrap_or_default(),
                        p.state.clone(),
                        p.pid.map(|p| p.to_string()).unwrap_or_default(),
                        p.account.clone(),
                        events::local_time(p.created, "%b %-d %H:%M"),
                    ],
                )
                .sort_key(9, p.created)
            })
            .collect();
        let prev = self.selected.clone();
        let wanted = self.pending_select.take().or_else(|| self.selected.clone());
        let key = wanted
            .as_ref()
            .and_then(|name| self.profiles.iter().position(|p| &p.name == name))
            .or_else(|| (!self.profiles.is_empty()).then_some(0));
        // Set before the table selects, so its SelectRow event is a no-op.
        let next = key.map(|k| self.profiles[k].name.clone());
        self.selected = next.clone();
        if prev != next
            && let Some(window) = window
        {
            self.form = None;
            self.confirm_delete = None;
            self.clear_inspect(window, cx);
            if next.is_some() && SECTIONS.get(self.section) == Some(&"WebAuthn") {
                self.load_passkeys(window, cx);
            }
        }
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match key.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn selected_profile(&self) -> Option<&Profile> {
        let name = self.selected.as_ref()?;
        self.profiles.iter().find(|p| &p.name == name)
    }

    /// Runs `f` in the read-write session; `ok` runs on success, then the list reloads.
    fn action(
        &mut self,
        f: &'static str,
        args: Value,
        ok: impl FnOnce(&mut Self, Value, &mut Context<Self>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(v) => {
                        ok(view, v, cx);
                        view.refresh(window, cx);
                    }
                    Err(e) => {
                        view.error = Some(e.clone());
                        cx.emit(ToolEvent::Error(e));
                    }
                }
            },
        ));
        cx.notify();
    }

    fn start(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        // Without `headed` the daemon uses the profile's own headless setting.
        let args = json!({"name": name});
        self.action(
            "browser.start",
            args,
            move |_, started, cx| cx.emit(ToolEvent::Info(started_line(&name, &started, false))),
            window,
            cx,
        );
    }

    fn stop(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.action(
            "browser.stop",
            json!({"name": name}),
            |_, _, _| (),
            window,
            cx,
        );
    }

    /// Another view (or Reset preferences) changed the default profile: marks it, emitting
    /// nothing back.
    pub(super) fn set_default_browser(&mut self, name: &str, cx: &mut Context<Self>) {
        if self.default != name {
            name.clone_into(&mut self.default);
            self.rebuild_table(None, cx);
        }
    }

    fn set_default(&mut self, name: String, cx: &mut Context<Self>) {
        self.default = name.clone();
        cx.emit(ToolEvent::DefaultBrowser(name));
        self.rebuild_table(None, cx);
    }

    fn delete(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        self.action(
            "browser.rm",
            json!({"name": name}),
            move |view, _, cx| {
                if view.default == name {
                    view.set_default(BROWSER_PROFILE.to_owned(), cx);
                }
                cx.emit(ToolEvent::Info(format!("Deleted browser profile {name}")));
            },
            window,
            cx,
        );
    }

    fn open_url(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.selected.clone() else {
            return;
        };
        if self.action_task.is_some() {
            return;
        }
        let url = self.url.read(cx).value().trim().to_owned();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            self.error = Some("Enter an http(s) URL.".into());
            cx.notify();
            return;
        }
        let args = json!({"name": name, "url": url});
        self.action(
            "browser.open",
            args,
            move |_, _, cx| cx.emit(ToolEvent::Info(format!("Opened {url} in {name}"))),
            window,
            cx,
        );
    }

    // MARK: New profile

    fn new_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.form = Some(Form {
            os: 0,
            device: 0,
            headed: true,
            account: 0,
        });
        self.accounts_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move { super::identity::names(&mut api, "account.ls", "name").await },
            |view: &mut Self, result: Result<Vec<String>, String>, _, cx| {
                view.accounts_task = None;
                if let Ok(names) = result {
                    view.accounts = names;
                }
                cx.notify();
            },
        ));
        self.confirm_delete = None;
        fill(&self.form_name, "", window, cx);
        self.form_name.update(cx, |s, cx| s.focus(window, cx));
        if self.templates.is_empty() && self.templates_task.is_none() {
            self.templates_error = None;
            // Read-write: the first call may install the fingerprint library.
            self.templates_task = Some(shared::request(
                window,
                cx,
                true,
                "browser.templates",
                json!({}),
                |view: &mut Self, result: Result<Items<Template>, String>, _, _| {
                    view.templates_task = None;
                    match result {
                        Ok(list) => view.templates = list.items,
                        Err(e) => view.templates_error = Some(e),
                    }
                },
            ));
        }
        cx.notify();
    }

    /// The templates claiming `OSES[os]`.
    fn devices(&self, os: usize) -> impl Iterator<Item = &Template> {
        self.templates
            .iter()
            .filter(move |t| t.platform == OSES[os])
    }

    fn create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = &self.form else { return };
        if self.action_task.is_some() {
            return;
        }
        let name = self.form_name.read(cx).value().trim().to_owned();
        if !super::identity::valid_key(&name) {
            self.error = Some("Profile names use letters, digits, - _ . (≤ 64).".into());
            cx.notify();
            return;
        }
        if self.profiles.iter().any(|p| p.name == name) {
            self.error = Some(format!("A profile named {name} exists."));
            cx.notify();
            return;
        }
        let mut args = json!({"name": name, "headed": form.headed});
        if let Some(account) = form
            .account
            .checked_sub(1)
            .and_then(|i| self.accounts.get(i))
        {
            args["account"] = json!(account);
        }
        match form
            .device
            .checked_sub(1)
            .and_then(|i| self.devices(form.os).nth(i))
        {
            Some(t) => args["template"] = json!(t.template),
            None => args["platform"] = json!(OSES[form.os]),
        }
        self.action(
            "browser.new",
            args,
            move |view, reply, cx| {
                view.form = None;
                view.pending_select = Some(name.clone());
                let template = reply["template"].as_str().unwrap_or_default();
                cx.emit(ToolEvent::Info(format!(
                    "Created browser profile {name} ({template})"
                )));
            },
            window,
            cx,
        );
    }

    // MARK: Open browser

    /// Starts the default profile through the proxy (Burp's "Open browser"). The engine and
    /// the profile are set up on first use; a legacy `desktop` profile that claims a phone is
    /// replaced by a macOS one once.
    pub(super) fn open_default(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.open_task.is_some() {
            return;
        }
        let default = self.default.clone();
        self.error = None;
        self.opening = Some(default.clone());
        self.open_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                async fn list(api: &mut live::Api) -> Result<Vec<Profile>, String> {
                    Ok(
                        live::call::<Items<Profile>>(api, true, "browser.ls", json!({}))
                            .await?
                            .items,
                    )
                }
                let fresh =
                    json!({"name": BROWSER_PROFILE, "platform": DEFAULT_PLATFORM, "headed": true});
                let mut notes = Vec::new();
                let profiles = list(&mut api).await?;
                let name = if profiles.iter().any(|p| p.name == default) {
                    default
                } else {
                    if default != BROWSER_PROFILE {
                        notes.push(format!(
                            "Default profile {default} is not in this project; using {BROWSER_PROFILE}"
                        ));
                    }
                    BROWSER_PROFILE.to_owned()
                };
                let existing = profiles.iter().find(|p| p.name == name);
                // Only legacy random profiles have no template, so this runs at most once.
                let legacy_phone = name == BROWSER_PROFILE
                    && existing.is_some_and(|p| {
                        p.template.is_empty() && p.fp.as_ref().is_some_and(|f| f.mobile)
                    });
                if legacy_phone {
                    // Keep the vault account link (and its passkeys) of the replaced profile.
                    let mut replacement = fresh.clone();
                    if let Some(account) = existing
                        .map(|p| p.account.as_str())
                        .filter(|a| !a.is_empty())
                    {
                        replacement["account"] = json!(account);
                    }
                    live::call::<Value>(&mut api, false, "browser.rm", json!({"name": name}))
                        .await?;
                    live::call::<Value>(&mut api, false, "browser.new", replacement).await?;
                    notes.push(format!(
                        "Replaced the phone fingerprint of profile {BROWSER_PROFILE} with a {DEFAULT_PLATFORM} one"
                    ));
                } else if existing.is_none() {
                    let created = live::call::<Value>(&mut api, false, "browser.new", fresh).await;
                    // Someone else (an earlier click, an agent) may have created it meanwhile.
                    if let Err(e) = created
                        && !list(&mut api).await?.iter().any(|p| p.name == name)
                    {
                        return Err(e);
                    }
                }
                let started = live::call::<Value>(
                    &mut api,
                    false,
                    "browser.start",
                    json!({"name": name, "headed": true}),
                )
                .await?;
                Ok((name, started, notes))
            },
            |view: &mut Self, result: Result<(String, Value, Vec<String>), String>, window, cx| {
                view.open_task = None;
                view.opening = None;
                match result {
                    Ok((name, started, notes)) => {
                        for note in notes {
                            cx.emit(ToolEvent::Info(note));
                        }
                        cx.emit(ToolEvent::Info(started_line(&name, &started, true)));
                        view.refresh(window, cx);
                    }
                    Err(e) => {
                        let e = format!("Cannot open the browser: {e}");
                        cx.emit(ToolEvent::Error(e.clone()));
                        view.error = Some(e);
                    }
                }
            },
        ));
        cx.notify();
    }

    // MARK: Rendering

    fn toolbar(&self, cx: &Context<Self>) -> Div {
        let running = self.profiles.iter().filter(|p| p.running()).count();
        let mut summary = match self.profiles.len() {
            1 => format!("1 profile · {running} running"),
            n => format!("{n} profiles · {running} running"),
        };
        if let Some(name) = &self.opening {
            summary.push_str(&format!(" · Opening {name}…"));
        }
        widgets::toolbar(cx)
            .child(
                widgets::button("browser-new", "New profile…", cx)
                    .icon(IconName::Plus)
                    .disabled(self.form.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.new_profile(window, cx))),
            )
            .child(
                widgets::button("browser-refresh", "Refresh", cx)
                    .ghost()
                    .icon(IconName::RefreshCw)
                    .disabled(self.list_task.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
            )
            .child(
                widgets::button("browser-engine", "Engine…", cx)
                    .ghost()
                    .selected(self.engine_open)
                    .tooltip("The browser engine: version, updates, install")
                    .on_click(cx.listener(|view, _, window, cx| {
                        if view.engine_open {
                            view.engine_open = false;
                            cx.notify();
                        } else {
                            view.engine_check(window, cx);
                        }
                    })),
            )
            .child(div().flex_1())
            .child(widgets::label(summary, cx))
    }

    fn detail(&self, p: &Profile, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.action_task.is_some();
        let running = p.running();
        let is_default = p.name == self.default;
        let fp = p.fp.as_ref();
        let name = p.name.clone();
        let header = h_flex()
            .gap_3()
            .min_w_0()
            .child(
                div()
                    .min_w_0()
                    .truncate()
                    .typeset(TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(p.name.clone()),
            )
            .child(
                h_flex()
                    .flex_none()
                    .gap_1()
                    .text_color(if running {
                        t.success
                    } else {
                        t.muted_foreground
                    })
                    .child(dot(if running {
                        t.success
                    } else {
                        t.muted_foreground
                    }))
                    .child(if running { "Running" } else { "Stopped" }),
            )
            .when(is_default, |el| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_1()
                        .text_color(t.muted_foreground)
                        .child(Icon::new(IconName::Star).xsmall())
                        .child("Default"),
                )
            });
        let created = events::local_time(p.created, "%b %-d %Y %H:%M");
        let props = v_flex()
            .gap_1()
            .child(widgets::prop("Tag", p.tag.clone(), cx))
            .child(widgets::prop(
                "Device",
                if p.template.is_empty() {
                    "random (legacy)".to_owned()
                } else {
                    p.template.clone()
                },
                cx,
            ))
            .child(widgets::prop(
                "OS",
                fp.map_or("—", |f| f.platform.as_str()).to_owned(),
                cx,
            ))
            .child(widgets::prop("Type", type_label(fp).to_owned(), cx))
            .child(widgets::prop(
                "Screen",
                fp.map(|f| f.screen.clone()).unwrap_or_default(),
                cx,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_start()
                    .child(widgets::prop_label("User agent", cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(t.mono_font_family.clone())
                            .child(SelectableText::new(
                                "browser-ua",
                                fp.map(|f| f.ua.clone()).unwrap_or_default(),
                            )),
                    ),
            )
            .child(widgets::prop(
                "Window",
                if p.headless { "Headless" } else { "Headed" }.to_owned(),
                cx,
            ))
            .child(widgets::prop("Account", p.account.clone(), cx))
            .child(widgets::prop("Created", created, cx))
            .child(widgets::prop(
                "PID",
                p.pid.map(|p| p.to_string()).unwrap_or_default(),
                cx,
            ));
        let (start, stop, default, delete) =
            (name.clone(), name.clone(), name.clone(), name.clone());
        let actions = h_flex()
            .flex_wrap()
            .gap_2()
            .child(
                widgets::button("browser-start", "Start", cx)
                    .primary()
                    .icon(IconName::Play)
                    .disabled(running || busy)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.start(start.clone(), window, cx)
                    })),
            )
            .child(
                widgets::button("browser-stop", "Stop", cx)
                    .icon(IconName::Square)
                    .disabled(!running || busy)
                    .on_click(
                        cx.listener(move |view, _, window, cx| view.stop(stop.clone(), window, cx)),
                    ),
            )
            .child(
                widgets::button("browser-default", "Set as default", cx)
                    .icon(IconName::Star)
                    .disabled(is_default)
                    .tooltip(by_os!(
                        "Open browser (⌘⇧B) starts this profile",
                        "Open browser (Ctrl+Shift+B) starts this profile"
                    ))
                    .on_click(
                        cx.listener(move |view, _, _, cx| view.set_default(default.clone(), cx)),
                    ),
            )
            .child(
                widgets::button("browser-delete", "Delete…", cx)
                    .danger()
                    .icon(IconName::Delete)
                    .disabled(busy)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.confirm_delete = Some(delete.clone());
                        cx.notify();
                    })),
            );
        let confirm = (self.confirm_delete.as_ref() == Some(&p.name)).then(|| {
            let rm = name.clone();
            v_flex()
                .gap_2()
                .p_3()
                .rounded(t.radius)
                .border_1()
                .border_color(t.danger.alpha(0.5))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("Delete \u{201c}{}\u{201d}?", p.name)),
                )
                .child(
                    div()
                        .text_color(t.muted_foreground)
                        .child("Its cookies, storage and browser state are deleted too."),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            widgets::button("browser-delete-cancel", "Cancel", cx).on_click(
                                cx.listener(|view, _, _, cx| {
                                    view.confirm_delete = None;
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(
                            widgets::button("browser-delete-confirm", "Delete", cx)
                                .danger()
                                .disabled(busy)
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.delete(rm.clone(), window, cx)
                                })),
                        ),
                )
        });
        let open = v_flex()
            .gap_1()
            .child(widgets::prop_label("Open a URL", cx))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(widgets::input(&self.url, "URL", cx)),
                    )
                    .child(
                        widgets::button("browser-open", "Open", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.open_url(window, cx))),
                    ),
            );
        let labels: Vec<SharedString> = SECTIONS.iter().map(|&l| l.into()).collect();
        let tabs = widgets::tabs(
            "browser-detail-tab",
            &labels,
            self.section,
            true,
            cx,
            |view: &mut Self, i, window, cx| {
                view.section = i;
                view.inspect_error = None;
                if SECTIONS.get(i) == Some(&"WebAuthn") {
                    view.load_passkeys(window, cx);
                }
                cx.notify();
            },
        );
        let body = if self.section == 0 {
            v_flex()
                .gap_4()
                .child(props)
                .child(actions)
                .children(confirm)
                .child(open)
        } else if !running {
            v_flex().gap_2().child(
                div()
                    .text_color(t.muted_foreground)
                    .child("Start the profile first: this section reads its live page."),
            )
        } else {
            self.section_view(cx)
        };
        v_flex()
            .gap_4()
            .child(header)
            .child(tabs)
            .when_some(self.inspect_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(body)
    }

    /// The selected section of a running profile.
    fn section_view(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.inspect_task.is_some();
        let boxed = |e: &Entity<EditorState>, name: &'static str, h: f32, readonly: bool| {
            div()
                .h(px(h))
                .rounded(px(6.))
                .border_1()
                .border_color(t.border)
                .overflow_hidden()
                .child(
                    Editor::new(e)
                        .bordered(false)
                        .readonly(readonly)
                        .aria_label(name)
                        .h(relative(1.)),
                )
        };
        match self.section {
            1 => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(widgets::input(&self.cookie_domain, "Cookie domain", cx)))
                        .child(
                            Checkbox::new("browser-cookie-reveal")
                                .label("Reveal")
                                .checked(self.cookie_reveal)
                                .tooltip("Show cookie values (audited)")
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.cookie_reveal = *on;
                                    cx.notify();
                                })),
                        )
                        .child(
                            widgets::button("browser-cookies", "Load", cx)
                                .loading(busy)
                                .disabled(busy)
                                .on_click(cx.listener(|view, _, window, cx| view.load_cookies(window, cx))),
                        ),
                )
                .child(div().h(px(260.)).child(if self.cookies_loaded {
                    grid::table(&self.cookie_table, cx)
                        .accessibility_label("Profile cookies")
                        .into_any_element()
                } else {
                    div().text_color(t.muted_foreground).child("Load lists the page's cookies.").into_any_element()
                }))
                .child(match &self.cookie_import {
                    None => h_flex().child(
                        widgets::button("browser-cookie-import", "Import JSON…", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.cookie_import = Some(cx.new(|cx| {
                                    let mut e = EditorState::new(window, cx)
                                        .line_number(false)
                                        .soft_wrap(true)
                                        .placeholder(r#"[{"name":"sid","value":"…","domain":"app.example","path":"/"}]"#);
                                    highlight::install(&mut e, "json", cx);
                                    e
                                }));
                                cx.notify();
                            })),
                    ),
                    Some(editor) => v_flex()
                        .gap_2()
                        .child(h_flex().gap_1().child(widgets::label("Cookies to import", cx)).child(
                            widgets::help_text(
                                "cookie-import-help",
                                "Cookie import",
                                "Paste a CDP CookieParam array (JSON).",
                            ),
                        ))
                        .child(boxed(editor, "Cookies to import", 120., false))
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    widgets::button("browser-cookie-set", "Set cookies", cx)
                                        .primary()
                                        .disabled(busy)
                                        .on_click(cx.listener(|view, _, window, cx| view.import_cookies(window, cx))),
                                )
                                .child(
                                    widgets::button("browser-cookie-cancel", "Cancel", cx)
                                        .ghost()
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.cookie_import = None;
                                            cx.notify();
                                        })),
                                ),
                        ),
                }),
            2 => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(widgets::input(&self.storage_origin, "Storage origin", cx)))
                        .child(
                            Checkbox::new("browser-storage-reveal")
                                .label("Reveal")
                                .checked(self.storage_reveal)
                                .tooltip("Show stored values (audited)")
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.storage_reveal = *on;
                                    cx.notify();
                                })),
                        )
                        .child(
                            widgets::button("browser-storage", "Load", cx)
                                .loading(busy)
                                .disabled(busy)
                                .on_click(cx.listener(|view, _, window, cx| view.load_storage(window, cx))),
                        ),
                )
                .child(widgets::prop_label("localStorage", cx))
                .child(boxed(&self.storage_local, "localStorage", 160., true))
                .child(widgets::prop_label("sessionStorage", cx))
                .child(boxed(&self.storage_session, "sessionStorage", 160., true)),
            3 => v_flex()
                .gap_2()
                .child(widgets::prop_label("JavaScript", cx))
                .child(boxed(&self.js, "JavaScript", 90., false))
                .child(
                    h_flex().child(
                        widgets::button("browser-eval", "Run", cx)
                            .primary()
                            .loading(busy)
                            .disabled(busy)
                            .tooltip("Evaluate in the page (promises awaited)")
                            .on_click(cx.listener(|view, _, window, cx| view.run_js(window, cx))),
                    ),
                )
                .child(widgets::prop_label("CDP", cx))
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().flex_1().child(widgets::input(&self.cdp_method, "CDP method", cx)))
                        .child(
                            Checkbox::new("browser-cdp-page")
                                .label("Page target")
                                .checked(self.cdp_page)
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.cdp_page = *on;
                                    cx.notify();
                                })),
                        ),
                )
                .child(boxed(&self.cdp_params, "CDP params", 70., false))
                .child(
                    h_flex().child(
                        widgets::button("browser-cdp", "Send", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.run_cdp(window, cx))),
                    ),
                )
                .child(widgets::prop_label("Result", cx))
                .child(boxed(&self.console_out, "Console result", 200., true)),
            4 => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            widgets::button("browser-shot", "Capture", cx)
                                .primary()
                                .loading(busy)
                                .disabled(busy)
                                .on_click(cx.listener(|view, _, window, cx| view.screenshot(window, cx))),
                        )
                        .child(
                            Checkbox::new("browser-shot-full")
                                .label("Full page")
                                .checked(self.shot_full)
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.shot_full = *on;
                                    cx.notify();
                                })),
                        ),
                )
                .when_some(self.shot.clone(), |el, path| {
                    let (copy, reveal) = (path.clone(), path.clone());
                    el.child(
                        div()
                            .w_full()
                            .h(px(320.))
                            .rounded(px(6.))
                            .border_1()
                            .border_color(t.border)
                            .overflow_hidden()
                            .child(
                                img(std::path::PathBuf::from(&path))
                                    .size_full()
                                    .object_fit(ObjectFit::Contain),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().min_w_0().truncate().child(path))
                            .child(
                                widgets::button("browser-shot-copy", "Copy path", cx)
                                    .ghost()
                                    .on_click(move |_, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()))
                                    }),
                            )
                            .child(
                                widgets::button(
                                    "browser-shot-reveal",
                                    by_os!("Reveal in Finder", "Show in Folder"),
                                    cx,
                                )
                                    .ghost()
                                    .on_click(move |_, _, cx| cx.reveal_path(std::path::Path::new(&reveal))),
                            ),
                    )
                }),
            _ => {
                let flag = |i: usize, id: &'static str, label: &'static str| {
                    Checkbox::new(id)
                        .label(label)
                        .checked(self.webauthn[i])
                        .on_click(cx.listener(move |view, on: &bool, _, cx| {
                            view.webauthn[i] = *on;
                            cx.notify();
                        }))
                };
                v_flex()
                    .gap_2()
                    .child(flag(0, "browser-wa-up", "User presence off (bad UP)"))
                    .child(flag(1, "browser-wa-uv", "User verification off (bad UV)"))
                    .child(flag(2, "browser-wa-sig", "Bogus signature"))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                widgets::button("browser-wa-apply", "Apply", cx)
                                    .primary()
                                    .disabled(busy)
                                    .on_click(cx.listener(|view, _, window, cx| view.set_webauthn(false, window, cx))),
                            )
                            .child(
                                widgets::button("browser-wa-reset", "Reset", cx)
                                    .ghost()
                                    .disabled(busy)
                                    .on_click(cx.listener(|view, _, window, cx| view.set_webauthn(true, window, cx))),
                            )
                            .child(widgets::help_text(
                                "webauthn-help",
                                "WebAuthn flags",
                                "Bend the page's virtual authenticator for the next WebAuthn ceremonies.",
                            )),
                    )
                    .child(widgets::heading("Account passkeys", cx))
                    .when(self.passkeys.is_empty(), |el| {
                        el.child(div().text_color(t.muted_foreground).child(
                            "No passkeys: link a vault account to the profile (New profile…) and create them in Identity › Passkeys.",
                        ))
                    })
                    .children(self.passkeys.iter().map(|p| {
                        let text = |k: &str| p[k].as_str().unwrap_or_default().to_owned();
                        widgets::prop(
                            "Passkey",
                            format!(
                                "{} · {} · {} · sign count {}",
                                text("rp"),
                                p["handle"].as_str().and_then(|h| h.strip_prefix("kage://acct/")).and_then(|r| r.split('/').next()).unwrap_or_default(),
                                text("credential_id"),
                                p["sign_count"].as_i64().map_or_else(|| "none".to_owned(), |n| n.to_string())
                            ),
                            cx,
                        )
                    }))
                    .when_some(self.webauthn_reply.as_ref(), |el, r| {
                        let on = |k: &str| if r[k].as_bool() == Some(true) { "on" } else { "off" };
                        el.child(widgets::prop(
                            "Applied",
                            format!(
                                "bad UP {} · bad UV {} · bogus signature {}",
                                on("isBadUP"),
                                on("isBadUV"),
                                on("isBogusSignature")
                            ),
                            cx,
                        ))
                    })
            }
        }
    }

    /// The Engine… card.
    fn engine_card(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.engine_task.is_some();
        let info = self.engine.as_ref();
        let installed = info.is_some_and(|v| {
            v.get("installed")
                .is_some_and(|i| !i.is_null() && i != &json!(false) && i != &json!(""))
        });
        let sync = info.is_some_and(|v| v["sync_needed"].as_bool() == Some(true));
        let props: Vec<(String, String)> = info
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .map(|(k, v)| {
                        let text = match v {
                            Value::String(s) => s.clone(),
                            Value::Null => "—".into(),
                            other => other.to_string(),
                        };
                        (k.replace('_', " "), text)
                    })
                    .collect()
            })
            .unwrap_or_default();
        v_flex()
            .mx_3()
            .my_2()
            .p_3()
            .gap_1()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .child(widgets::heading("Browser engine", cx))
            .when(info.is_none(), |el| {
                el.child(widgets::label(if busy { "Checking…" } else { "—" }, cx))
            })
            .children(props.into_iter().map(|(k, v)| {
                h_flex()
                    .gap_2()
                    .min_w_0()
                    .child(
                        div()
                            .w(px(140.))
                            .flex_none()
                            .text_color(t.muted_foreground)
                            .child(k),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(v),
                    )
            }))
            .when(sync, |el| {
                el.child(div().text_color(t.warning).child(
                    "The engine fork must sync upstream before fresh installs (sync_needed).",
                ))
            })
            .child(
                h_flex()
                    .gap_2()
                    .pt_1()
                    .child(
                        widgets::button(
                            "browser-engine-install",
                            if installed { "Reinstall" } else { "Install" },
                            cx,
                        )
                        .primary()
                        .loading(busy)
                        .disabled(busy)
                        .tooltip("Downloads the engine into the per-user cache (takes a while)")
                        .on_click(cx.listener(
                            move |view, _, window, cx| view.engine_install(installed, window, cx),
                        )),
                    )
                    .child(
                        Checkbox::new("browser-engine-widevine")
                            .label("Widevine")
                            .checked(self.engine_widevine.unwrap_or(self.config_widevine))
                            .tooltip("Also fetch the Widevine CDM")
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.engine_widevine = Some(*on);
                                cx.notify();
                            })),
                    ),
            )
    }

    fn form(&self, form: &Form, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.action_task.is_some();
        let os = OSES[form.os];
        let mut devices: Vec<SharedString> = vec![format!("Random {os} device").into()];
        devices.extend(
            self.devices(form.os)
                .map(|t| SharedString::from(format!("{} · {}", t.template, t.screen))),
        );
        let loading = self.templates_task.is_some();
        let group = |label: &'static str, control: AnyElement| {
            v_flex()
                .gap_1()
                .child(widgets::prop_label(label, cx))
                .child(control)
        };
        v_flex()
            .gap_4()
            .child(widgets::heading("New profile", cx))
            .child(group(
                "Name",
                widgets::input(&self.form_name, "Profile name", cx).into_any_element(),
            ))
            .child(group(
                "OS",
                h_flex()
                    .child(widgets::choice(
                        "browser-os",
                        &OSES,
                        form.os,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            if let Some(f) = &mut view.form {
                                f.os = i;
                                f.device = 0;
                            }
                            cx.notify();
                        },
                    ))
                    .into_any_element(),
            ))
            .child(group(
                "Device",
                h_flex()
                    .gap_2()
                    .child(widgets::choice_list(
                        "browser-device",
                        devices,
                        form.device,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            if let Some(f) = &mut view.form {
                                f.device = i;
                            }
                            cx.notify();
                        },
                    ))
                    .when(loading, |el| {
                        el.child(widgets::label("Loading templates…", cx))
                    })
                    .into_any_element(),
            ))
            .when_some(self.templates_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child({
                let names: Vec<SharedString> = std::iter::once(SharedString::from("No account"))
                    .chain(self.accounts.iter().map(|a| a.clone().into()))
                    .collect();
                h_flex()
                    .gap_2()
                    .child(widgets::label("Vault account", cx))
                    .child(widgets::choice_list(
                        "browser-account",
                        names,
                        form.account,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            if let Some(f) = &mut view.form {
                                f.account = i;
                            }
                            cx.notify();
                        },
                    ))
                    .child(widgets::help_text(
                        "profile-account-help",
                        "Account",
                        "Its passkeys answer WebAuthn in this profile",
                    ))
            })
            .child(
                Checkbox::new("browser-headed")
                    .label("Show a window")
                    .checked(form.headed)
                    .on_click(cx.listener(|view, checked: &bool, _, cx| {
                        if let Some(f) = &mut view.form {
                            f.headed = *checked;
                        }
                        cx.notify();
                    })),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button(
                            "browser-create",
                            if busy { "Creating…" } else { "Create" },
                            cx,
                        )
                        .primary()
                        .loading(busy)
                        .disabled(busy)
                        .on_click(cx.listener(|view, _, window, cx| view.create(window, cx))),
                    )
                    .child(
                        widgets::button("browser-cancel", "Cancel", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.form = None;
                                cx.notify();
                            })),
                    ),
            )
    }
}

impl Render for BrowserView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let side = match (&self.form, self.selected_profile()) {
            (Some(form), _) => self.form(form, cx),
            (None, Some(p)) => self.detail(p, cx),
            (None, None) => div()
                .text_color(t.muted_foreground)
                .child("Select a profile."),
        };
        widgets::island(cx)
            .child(self.toolbar(cx))
            .when(self.engine_open, |el| el.child(self.engine_card(cx)))
            .when_some(self.list_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("browser-split")
                        .child(resizable_panel().child(if self.profiles.is_empty() {
                            widgets::empty(
                                "No browser profiles",
                                by_os!(
                                    "Create one with New profile…, or press ⌘⇧B to open the default macOS profile.",
                                    "Create one with New profile…, or press Ctrl+Shift+B to open the default Linux profile."
                                ),
                                cx,
                            )
                            .into_any_element()
                        } else {
                            grid::table(&self.table, cx)
                                .accessibility_label("Browser profiles")
                                .into_any_element()
                        }))
                        .child(
                            resizable_panel()
                                .size(px(540.))
                                .size_range(px(300.)..px(900.))
                                .child(
                                    v_flex()
                                        .id("browser-side")
                                        .size_full()
                                        .border_l_1()
                                        .border_color(t.border)
                                        .p_3()
                                        .overflow_y_scroll()
                                        .child(side),
                                ),
                        ),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn origins_and_cookie_cells() {
        assert_eq!(
            origin_of("https://a.test:8443/x?y#z"),
            "https://a.test:8443"
        );
        assert_eq!(origin_of(" http://a.test "), "http://a.test");
        assert_eq!(origin_of("about:blank"), "");
        assert_eq!(origin_of("file:///tmp/x"), "");
        let c = json!({"name": "sid", "domain": ".a.test", "path": "/", "value": "v", "secure": true, "httpOnly": false, "sameSite": "Lax", "expires": -1});
        let cells = cookie_cells(&c);
        assert_eq!(cells[0], "sid");
        assert_eq!(cells[4], "✓");
        assert_eq!(cells[5], "");
        assert_eq!(cells[7], "Session");
    }
}

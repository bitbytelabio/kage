//! Browser: the project's ShardX browser profiles (fingerprint, state, default), ShardBrowser
//! style, and "Open browser".

use gpui::{
    base::SelectableText,
    component::{
        ActiveTheme, Disableable, Icon, IconName, Sizable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{InputEvent, InputState},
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
    live,
    shared::{self, Debounce, Items, ToolEvent},
    shell::dot,
    theme::{TITLE, Typeset},
    widgets,
};

/// The profile "Open browser" starts unless another one is the default; created on first use.
pub(super) const BROWSER_PROFILE: &str = "desktop";
/// The OS a new default profile claims: the host's (the app is macOS-only).
const DEFAULT_PLATFORM: &str = "macOS";
const OSES: [&str; 4] = ["macOS", "Windows", "Linux", "Android"];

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
}

/// Whether `name` is a valid profile name (`[A-Za-z0-9._-]{1,64}`, as the daemon checks).
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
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
    _subscriptions: Vec<Subscription>,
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
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, _, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                    && let Some(p) = view.profiles.get(key)
                    // A rebuild re-selects the current row (and may emit SelectRow): not a pick.
                    && view.selected.as_ref() != Some(&p.name)
                {
                    view.selected = Some(p.name.clone());
                    view.form = None;
                    view.confirm_delete = None;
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
            _subscriptions: subscriptions,
        }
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
        fill(&self.url, "", window, cx);
        fill(&self.form_name, "", window, cx);
        self.rebuild_table(cx);
        cx.notify();
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::request(
            window,
            cx,
            false,
            "browser.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<Profile>, String>, _, cx| {
                view.list_task = None;
                match result {
                    Ok(list) => {
                        view.list_error = None;
                        view.profiles = list.items;
                        view.rebuild_table(cx);
                    }
                    Err(e) => view.list_error = Some(e),
                }
            },
        ));
    }

    fn rebuild_table(&mut self, cx: &mut Context<Self>) {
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
            })
            .collect();
        let key = self
            .selected
            .as_ref()
            .and_then(|name| self.profiles.iter().position(|p| &p.name == name))
            .or_else(|| (!self.profiles.is_empty()).then_some(0));
        // Set before the table selects, so its SelectRow event is a no-op.
        self.selected = key.map(|k| self.profiles[k].name.clone());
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
        let args = json!({"name": name, "headed": true});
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

    fn set_default(&mut self, name: String, cx: &mut Context<Self>) {
        self.default = name.clone();
        cx.emit(ToolEvent::DefaultBrowser(name));
        self.rebuild_table(cx);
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
        });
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
        if !valid_name(&name) {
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
                view.selected = Some(name.clone());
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
            .child(prop("Tag", p.tag.clone(), cx))
            .child(prop(
                "Device",
                if p.template.is_empty() {
                    "random (legacy)".to_owned()
                } else {
                    p.template.clone()
                },
                cx,
            ))
            .child(prop(
                "OS",
                fp.map_or("—", |f| f.platform.as_str()).to_owned(),
                cx,
            ))
            .child(prop("Type", type_label(fp).to_owned(), cx))
            .child(prop(
                "Screen",
                fp.map(|f| f.screen.clone()).unwrap_or_default(),
                cx,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_start()
                    .child(prop_label("User agent", cx))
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
            .child(prop(
                "Window",
                if p.headless { "Headless" } else { "Headed" }.to_owned(),
                cx,
            ))
            .child(prop("Account", p.account.clone(), cx))
            .child(prop("Created", created, cx))
            .child(prop(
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
                    .tooltip("Open browser (⌘⇧B) starts this profile")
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
        let open = v_flex().gap_1().child(prop_label("Open a URL", cx)).child(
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
        v_flex()
            .gap_4()
            .child(header)
            .child(props)
            .child(actions)
            .children(confirm)
            .child(open)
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
            v_flex().gap_1().child(prop_label(label, cx)).child(control)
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

/// The muted label of a property row or form field.
fn prop_label(label: &'static str, cx: &App) -> Div {
    div()
        .flex_none()
        .w_24()
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

/// A label and a value on one line; the value truncates.
fn prop(label: &'static str, value: String, cx: &App) -> Div {
    h_flex()
        .gap_2()
        .min_w_0()
        .child(prop_label(label, cx))
        .child(div().flex_1().min_w_0().truncate().child(value))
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
                                "Create one with New profile…, or press ⌘⇧B to open the default macOS profile.",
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
                                .size(px(380.))
                                .size_range(px(300.)..px(600.))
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
    fn profile_names_follow_the_daemon_rule() {
        assert!(valid_name("desktop"));
        assert!(valid_name("a.b_c-1"));
        assert!(!valid_name(""));
        assert!(!valid_name("a b"));
        assert!(!valid_name(&"x".repeat(65)));
    }
}

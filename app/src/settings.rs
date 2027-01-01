use std::collections::{HashMap, VecDeque};

use super::*;
use gpui::component::input::EditorState;
use kage_settings::{KageConfig, Layer};
use preferences::{Density, Preferences, Preset};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Page {
    Proxy,
    Connections,
    Pools,
    Scanner,
    Collaborator,
    MailCaptcha,
    Browser,
    Project,
    Appearance,
    Layout,
    Shortcuts,
}

/// (page, title, group, search words: the row labels and keys on it)
const PAGES: [(Page, &str, &str, &str); 11] = [
    (
        Page::Proxy,
        "Proxy listener",
        "Kage",
        "listener port proxy.listen invisible pass-through passthrough decrypt intercept_only listeners reverse socks5 transparent dns wireguard phone device qr code record traffic proxy.capture",
    ),
    (
        Page::Connections,
        "Connections & TLS",
        "Kage",
        "verify upstream tls ca certificate fingerprint trust keychain nss pem export bundles routes upstream proxy wireguard tunnels vpn wg-quick client certificates mtls pkcs11 pkcs12 dns overrides ech",
    ),
    (
        Page::Pools,
        "Rate limits & pools",
        "Kage",
        "pacer rps rate limit resource pools concurrency delay backoff",
    ),
    (
        Page::Scanner,
        "Scanner",
        "Kage",
        "scan strength threshold confidence disabled rules alert filters passive scanning scan.passive credential headers authz.cred_headers",
    ),
    (
        Page::Collaborator,
        "Collaborator (OAST)",
        "Kage",
        "oast interactsh server api key token oast.token domains domain id_length nonce_length lengths check public pool poll",
    ),
    (
        Page::MailCaptcha,
        "Mail & Captcha",
        "Kage",
        "fumi mail token fumi.token captcha 2captcha api key captcha.api_key cap",
    ),
    (
        Page::Browser,
        "Browser",
        "Kage",
        "browser engine shardx widevine",
    ),
    (
        Page::Project,
        "Project",
        "Kage",
        "backup interval keep back up now linked projects links save temporary project",
    ),
    (
        Page::Appearance,
        "Appearance",
        "User interface",
        "theme accent density font monospace",
    ),
    (
        Page::Layout,
        "Layout & startup",
        "User interface",
        "event log height reset layout",
    ),
    (
        Page::Shortcuts,
        "Shortcuts",
        "User interface",
        "keyboard shortcuts hotkeys keymap keys go to palette record",
    ),
];

/// Sidebar groups and the pill naming where their settings are saved.
const GROUPS: [(&str, &str); 2] = [("Kage", "Global · Project"), ("User interface", "User")];

type ConfigAction = Box<dyn FnOnce(&mut Desktop, &mut Window, &mut Context<Desktop>)>;

pub(super) struct Settings {
    pub page: Page,
    pub(super) search: Entity<InputState>,
    accent: Entity<InputState>,
    ui: Entity<InputState>,
    mono: Entity<InputState>,
    pub error: Option<String>,
    pub theme_error: Option<String>,
    /// The Kage settings layer the pages show and edit.
    pub(super) layer: Layer,
    /// `config.show`, once loaded.
    pub(super) config: Option<KageConfig>,
    pub(super) config_task: Option<Task<()>>,
    pub(super) config_error: Option<String>,
    /// Actions waiting for `config_task` to succeed, in the order the user made them.
    pub(super) config_queue: VecDeque<ConfigAction>,
    pub(super) after_saves: Option<Layer>,
    /// Connection generation and daemon PID that issued the displayed listener IDs.
    daemon: Option<(u64, u32)>,
    /// Text keys and their inputs.
    pub(super) fields: Vec<(&'static str, Entity<InputState>)>,
    /// List keys and their editors (one item per line).
    pub(super) lists: Vec<(&'static str, Entity<EditorState>)>,
    /// Parse errors of list editors, by key.
    pub(super) list_errors: HashMap<&'static str, String>,
    /// Table forms for resource pools, upstream proxies, and DNS overrides.
    pub(super) structured: kage_settings::StructuredForms,
    /// Listeners, CA certificate, and client certificates.
    pub(super) net: net_settings::NetForms,
    /// WireGuard tunnels, and the devices of the wireguard listener.
    pub(super) wg: wireguard::WgForms,
    /// Backups, links, Save temporary project as…, and shortcut recording.
    pub(super) project: project_settings::ProjectForms,
    /// Result and error of the last `oast.check`.
    pub(super) oast_check: Option<serde_json::Value>,
    pub(super) oast_check_error: Option<String>,
    pub(super) oast_check_task: Option<Task<()>>,
}

impl Settings {
    /// A new project's config and links arrive asynchronously. Never show or commit the
    /// previous project's fields while those reads are pending or if they fail.
    pub(super) fn clear_project(&mut self, window: &mut Window, cx: &mut Context<Desktop>) {
        self.config = None;
        self.config_task = None;
        self.config_error = None;
        self.config_queue.clear();
        self.after_saves = None;
        self.daemon = None;
        self.list_errors.clear();
        for (_, input) in &self.fields {
            fill(input, "", window, cx);
        }
        for (_, editor) in &self.lists {
            editor.update(cx, |e, cx| e.set_value("", window, cx));
        }
        self.structured = kage_settings::StructuredForms::new(window, cx);
        self.net = net_settings::NetForms::new(window, cx);
        self.wg.clear(window, cx);
        self.project.clear_project(window, cx);
        self.oast_check = None;
        self.oast_check_error = None;
        self.oast_check_task = None;
    }

    pub(super) fn new(window: &mut Window, cx: &mut Context<Desktop>) -> Self {
        let search = field("Search settings…", window, cx);
        cx.subscribe_in(&search, window, |app, _, e: &InputEvent, w, cx| match e {
            InputEvent::Focus => {
                if app.settings.project.recording.take().is_some() {
                    cx.notify();
                }
            }
            InputEvent::Change => {
                app.settings.project.recording = None;
                app.wireguard_page_changed(w, cx);
                cx.notify();
            }
            _ => {}
        })
        .detach();
        let accent = field("#RRGGBB", window, cx);
        let ui = field("Inter", window, cx);
        let mono = field("JetBrains Mono", window, cx);
        for (i, input) in [&accent, &ui, &mono].into_iter().enumerate() {
            cx.subscribe(input, move |app, _, e: &InputEvent, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    app.apply_field(i, cx);
                }
            })
            .detach();
        }
        let fields = kage_settings::TEXT_KEYS
            .map(|(key, placeholder)| {
                let input = if kage_settings::SECRET_KEYS.contains(&key) {
                    secret_field(placeholder, window, cx)
                } else {
                    field(placeholder, window, cx)
                };
                cx.subscribe_in(&input, window, move |app, _, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        app.commit_field(key, false, window, cx);
                    } else if key == "net.upstream" && matches!(e, InputEvent::Change) {
                        cx.notify();
                    }
                })
                .detach();
                (key, input)
            })
            .to_vec();
        let lists = kage_settings::LIST_KEYS
            .into_iter()
            .filter(|(key, _)| !kage_settings::STRUCTURED_LIST_KEYS.contains(key))
            .map(|(key, placeholder)| {
                let editor = cx.new(|cx| {
                    EditorState::new(window, cx)
                        .line_number(true)
                        .soft_wrap(false)
                        .placeholder(placeholder)
                });
                (key, editor)
            })
            .collect();
        Self {
            page: Page::Proxy,
            search,
            accent,
            ui,
            mono,
            error: None,
            theme_error: None,
            layer: Layer::default(),
            config: None,
            config_task: None,
            config_error: None,
            config_queue: VecDeque::new(),
            after_saves: None,
            daemon: None,
            fields,
            lists,
            list_errors: HashMap::new(),
            structured: kage_settings::StructuredForms::new(window, cx),
            net: net_settings::NetForms::new(window, cx),
            wg: wireguard::WgForms::new(window, cx),
            project: project_settings::ProjectForms::new(window, cx),
            oast_check: None,
            oast_check_error: None,
            oast_check_task: None,
        }
    }
}

/// The page that edits Kage setting `key`.
pub(super) fn page_of(key: &str) -> Page {
    match key {
        "net.ca_certs" | "net.routes" | "net.dns_overrides" | "net.upstream" => Page::Connections,
        "pools" => Page::Pools,
        "backup.interval_min" | "backup.keep" => Page::Project,
        "scan.disabled" | "scan.filters" | "authz.cred_headers" => Page::Scanner,
        "oast.server" | "oast.token" | "oast.domains" | "oast.id_length" | "oast.nonce_length"
        | "oast.allow_public" | "oast.poll_secs" => Page::Collaborator,
        _ => Page::Proxy,
    }
}

fn row(label: &'static str) -> Div {
    h_flex()
        .flex_none()
        .min_h(px(34.))
        .gap_2()
        .child(div().w(px(108.)).flex_none().child(label))
}

pub(super) fn heading(label: &'static str, cx: &App) -> Div {
    div()
        .typeset(TITLE)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(cx.theme().accent_foreground)
        .child(label)
}

impl Desktop {
    pub(super) fn start_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let s = &mut self.settings;
        s.page = Page::Proxy;
        s.error = None;
        fill(&s.search, "", window, cx);
        s.structured.reset_ui();
        s.wg.reset_ui(window, cx);
        s.search.focus_handle(cx).focus(window, cx);
        self.sync_fields(window, cx);
        self.reconnect_settings(window, cx);
        self.load_links(cx);
        self.settings.project.recording = None;
    }

    /// `Ready` can follow a restart while Settings stays open. IDs in the new daemon may
    /// refer to different listeners; keep typed drafts, never a stale edit or removal target.
    pub(super) fn reconnect_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shared = cx.global::<Shared>();
        let daemon = shared
            .api
            .as_ref()
            .map(|_| (shared.generation, self.live_pid));
        let s = &mut self.settings;
        if s.daemon != daemon {
            s.daemon = daemon;
            s.config_task = None;
            s.config_queue.clear();
            s.after_saves = None;
            s.net.forget_listeners();
            s.wg.reconnect();
        }
        self.load_config(window, cx);
        self.load_net(window, cx);
        self.watch_wireguard(window, cx);
    }

    fn sync_fields(&self, window: &mut Window, cx: &mut App) {
        let p = &self.store.prefs;
        let c = cx.theme().primary.to_rgb();
        fill(
            &self.settings.accent,
            format!(
                "#{:02X}{:02X}{:02X}",
                (c.r * 255.).round() as u8,
                (c.g * 255.).round() as u8,
                (c.b * 255.).round() as u8
            ),
            window,
            cx,
        );
        fill(&self.settings.ui, p.ui_font.clone(), window, cx);
        fill(&self.settings.mono, p.mono_font.clone(), window, cx);
    }

    fn apply_field(&mut self, i: usize, cx: &mut Context<Self>) {
        let s = &self.settings;
        let value = [&s.accent, &s.ui, &s.mono][i].read(cx).value();
        let text = value.trim();
        let p = &mut self.store.prefs;
        let result = if i == 0 {
            p.set_accent(text)
        } else if !self.fonts.iter().any(|f| f == text)
            && !matches!(
                text,
                "Inter" | "JetBrains Mono" | "SF Mono" | "DejaVu Sans Mono" | ".SystemUIFont"
            )
        {
            Err("Enter an installed font family.")
        } else {
            if i == 1 {
                p.ui_font = text.to_owned();
            } else {
                p.mono_font = text.to_owned();
            }
            Ok(())
        };
        match result {
            Ok(()) => self.apply_preferences(cx),
            Err(e) => {
                self.settings.error = Some(e.into());
                cx.notify();
            }
        }
    }

    fn apply_preferences(&mut self, cx: &mut Context<Self>) {
        self.settings.error = None;
        self.metrics = theme::apply(&self.store.prefs, self.custom.as_deref(), &self.fonts, cx);
        self.brand.tint(self.metrics.ink, self.metrics.glow);
        self.store.queue();
        cx.notify();
    }

    fn load_theme(&mut self, path: PathBuf, window: &Window, cx: &mut Context<Self>) {
        let job = self
            .runtime
            .spawn_blocking(move || (std::fs::read_to_string(&path), path));
        self.theme_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await;
            let _ = this.update_in(cx, |app, window, cx| {
                let load = || -> anyhow::Result<_> {
                    let (content, path) = result?;
                    let text = content?;
                    theme::validate_custom(&text, cx.theme())?;
                    Ok((text, path))
                };
                match load() {
                    Ok((text, path)) => {
                        app.settings.theme_error = None;
                        app.custom = Some(text);
                        app.store.prefs.theme_path = Some(path);
                        app.apply_preferences(cx);
                        app.sync_fields(window, cx);
                    }
                    Err(e) => {
                        app.settings.theme_error = Some(format!("Theme not applied: {e}"));
                        cx.notify();
                    }
                }
            });
        }));
    }

    /// Re-renders the head for the window scale factor.
    pub(super) fn load_logo(&mut self, window: &Window, cx: &mut Context<Self>) {
        let renderer = cx.svg_renderer();
        let scale = window.scale_factor();
        let job = self
            .runtime
            .spawn_blocking(move || Brand::load(&renderer, scale));
        self.logo_task = Some(cx.spawn(async move |this, cx| {
            let result = job.await;
            let _ = this.update(cx, |app, cx| {
                if let Ok(Ok(mut brand)) = result {
                    brand.tint(app.metrics.ink, app.metrics.glow);
                    app.brand = brand;
                    cx.notify();
                }
            });
        }));
    }

    fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.theme_task = None;
        self.custom = None;
        self.settings.theme_error = None;
        self.settings.project.recording = None;
        self.store.protected = false;
        self.store.prefs = Preferences::default();
        self.close_drawer();
        self.previous = Some(self.root.clone());
        self.apply_preferences(cx);
        // Tables and Logger cache global ViewPrefs at creation; shortcuts need default bindings.
        cx.set_global(self.store.prefs.view.clone());
        self.views.sync_view_prefs(window, cx);
        self.each_detached(cx, |v, w, cx| v.sync_view_prefs(w, cx));
        self.rebind(cx);
        cx.refresh_windows();
        self.sync_fields(window, cx);
        // Open views show the defaults too: the default browser first, as Hold's default
        // sources follow it.
        self.sync_default_browser(cx);
        self.sync_proxy_prefs(None, window, cx);
    }

    fn choice(
        &self,
        label: &'static str,
        active: bool,
        cx: &Context<Self>,
        edit: impl Fn(&mut Preferences) + 'static,
    ) -> Button {
        self.button(label, label)
            .selected(active)
            .on_click(cx.listener(move |app, _, _, cx| {
                edit(&mut app.store.prefs);
                app.apply_preferences(cx);
            }))
    }

    fn font_row(&self, mono: bool, cx: &Context<Self>) -> Div {
        let p = &self.store.prefs;
        let (label, field, size, i) = if mono {
            ("Monospace", &self.settings.mono, p.mono_size, 2usize)
        } else {
            ("UI font", &self.settings.ui, p.ui_size, 1usize)
        };
        let step = |amount: f32, icon: IconName, label: &'static str| {
            Button::new((label, i))
                .small()
                .icon(icon)
                .accessibility_label(label)
                .tooltip(label)
                .on_click(cx.listener(move |app, _, _, cx| {
                    let p = &mut app.store.prefs;
                    let size = if mono {
                        &mut p.mono_size
                    } else {
                        &mut p.ui_size
                    };
                    *size = (*size + amount).clamp(10., 20.);
                    app.apply_preferences(cx);
                }))
        };
        row(label)
            .child(
                div()
                    .flex_1()
                    .max_w(px(242.))
                    .min_w_0()
                    .child(self.input(field, label)),
            )
            .child(
                self.button(("apply-font", i), "Apply")
                    .on_click(cx.listener(move |app, _, _, cx| app.apply_field(i, cx))),
            )
            .child(step(-0.5, IconName::Minus, "Decrease size"))
            .child(div().w(px(54.)).text_center().child(format!("{size} px")))
            .child(step(0.5, IconName::Plus, "Increase size"))
    }

    fn appearance(&self, cx: &Context<Self>) -> Div {
        let p = &self.store.prefs;
        let t = cx.theme();
        let presets = [("Dark", Preset::Dark), ("Light", Preset::Light)].map(|(label, preset)| {
            self.button(label, label)
                .selected(p.preset == preset && self.custom.is_none())
                .on_click(cx.listener(move |app, _, w, cx| {
                    app.theme_task = None;
                    app.custom = None;
                    app.settings.theme_error = None;
                    app.store.prefs.preset = preset;
                    app.store.prefs.theme_path = None;
                    app.apply_preferences(cx);
                    app.sync_fields(w, cx);
                }))
        });
        let swatches = theme::SWATCHES.map(|hex| {
            let color = Hsla::from(rgb(preferences::hex(hex).unwrap()));
            Button::new(hex)
                .ghost()
                .small()
                .tooltip(hex)
                .accessibility_label(hex)
                .child(
                    div()
                        .size(px(19.))
                        .rounded_full()
                        .bg(color)
                        .border_2()
                        .border_color(if t.primary == color {
                            t.foreground
                        } else {
                            color
                        }),
                )
                .on_click(cx.listener(move |app, _, w, cx| {
                    app.store.prefs.accent = Some(hex.into());
                    fill(&app.settings.accent, hex, w, cx);
                    app.apply_preferences(cx);
                }))
        });
        let densities = [
            ("Compact", Density::Compact),
            ("Default", Density::Default),
            ("Comfortable", Density::Comfortable),
        ]
        .map(|(label, d)| self.choice(label, p.density == d, cx, move |p| p.density = d));
        v_flex()
            .gap(px(3.))
            .child(heading("Appearance", cx))
            .child(
                row("Theme")
                    .children(presets)
                    .child(
                        self.button("import", "Import custom theme…")
                            .on_click(cx.listener(|app, _, w, cx| {
                                app.pick(
                                    false,
                                    w,
                                    cx,
                                    |app, e| app.settings.theme_error = Some(e),
                                    |app, path, w, cx| app.load_theme(path, w, cx),
                                );
                            })),
                    )
                    .when_some(p.theme_path.clone(), |el, path| {
                        el.child(
                            self.button("reload", "Reload")
                                .tooltip(path.display().to_string())
                                .on_click(cx.listener(move |app, _, w, cx| {
                                    app.load_theme(path.clone(), w, cx)
                                })),
                        )
                    }),
            )
            .when_some(self.settings.theme_error.clone(), |el, e| {
                el.child(div().text_color(t.warning).child(e))
            })
            .child(
                row("Accent")
                    .children(swatches)
                    .child(
                        div()
                            .w(px(110.))
                            .child(self.input(&self.settings.accent, "Custom hex")),
                    )
                    .child(
                        self.button("hex", "Apply")
                            .on_click(cx.listener(|app, _, _, cx| app.apply_field(0, cx))),
                    )
                    .when(p.accent.is_some(), |el| {
                        el.child(self.button("accent-reset", "Reset").ghost().on_click(
                            cx.listener(|app, _, w, cx| {
                                app.store.prefs.accent = None;
                                app.apply_preferences(cx);
                                app.sync_fields(w, cx);
                            }),
                        ))
                    }),
            )
            .child(row("Density").children(densities))
            .child(self.font_row(false, cx))
            .child(self.font_row(true, cx))
            .when_some(self.settings.error.clone(), |el, e| {
                el.child(div().text_color(t.danger).child(e))
            })
    }

    fn layout_page(&self, cx: &Context<Self>) -> Div {
        v_flex()
            .gap_4()
            .child(heading("Layout & startup", cx))
            .child(format!(
                "Event log height: {:.0}%",
                self.store.prefs.drawer_fraction * 100.
            ))
            .child(
                h_flex().child(
                    self.button("reset-layout", "Reset layout")
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.close_drawer();
                            app.previous = Some(app.root.clone());
                            app.store.prefs.drawer_fraction = 0.35;
                            app.store.queue();
                            cx.notify();
                        })),
                ),
            )
    }

    /// The pages the settings search leaves (indexes into `PAGES`).
    fn visible_pages(&self, cx: &App) -> Vec<usize> {
        let query = self.settings.search.read(cx).value().to_lowercase();
        (0..PAGES.len())
            .filter(|&i| {
                let (_, title, _, words) = PAGES[i];
                title.to_lowercase().contains(&query) || words.contains(&query)
            })
            .collect()
    }

    /// The page Settings shows: the selected one, or the first one the search leaves.
    pub(super) fn shown_page(&self, cx: &App) -> Option<Page> {
        Self::current_page(&self.visible_pages(cx), self.settings.page)
    }

    fn current_page(visible: &[usize], page: Page) -> Option<Page> {
        visible
            .iter()
            .map(|&i| PAGES[i].0)
            .find(|&p| p == page)
            .or_else(|| visible.first().map(|&i| PAGES[i].0))
    }

    pub(super) fn settings(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let s = &self.settings;
        let visible = self.visible_pages(cx);
        let current = Self::current_page(&visible, s.page);
        let mut sidebar = v_flex()
            .w(px(260.))
            .flex_none()
            .border_r_1()
            .border_color(t.border)
            .bg(t.secondary)
            .p_4()
            .gap_1()
            .child(self.input(&s.search, "Search settings").cleanable(true));
        for (group, pill) in GROUPS {
            let pages: Vec<usize> = visible
                .iter()
                .copied()
                .filter(|&i| PAGES[i].2 == group)
                .collect();
            if pages.is_empty() {
                continue;
            }
            sidebar = sidebar.child(
                h_flex()
                    .mt_3()
                    .mb_1()
                    .typeset(CAPTION)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.muted_foreground)
                    .child(div().flex_1().child(group))
                    .child(
                        div()
                            .px_1p5()
                            .rounded(px(4.))
                            .bg(t.secondary_active)
                            .font_weight(FontWeight::NORMAL)
                            .child(pill),
                    ),
            );
            for i in pages {
                let (page, title, _, _) = PAGES[i];
                let selected = current == Some(page);
                sidebar = sidebar.child(
                    div()
                        .id(("settings-page", i))
                        .h(px(28.))
                        .px_3()
                        .rounded(px(6.))
                        .flex()
                        .items_center()
                        .map(|d| {
                            if selected {
                                d.bg(m.tab_active).text_color(t.accent_foreground)
                            } else {
                                d.text_color(t.foreground).hover(|s| s.bg(t.list_hover))
                            }
                        })
                        .child(title)
                        .on_click(cx.listener(move |app, _, window, cx| {
                            app.settings.page = page;
                            app.settings.project.recording = None;
                            app.wireguard_page_changed(window, cx);
                            cx.notify();
                        })),
                );
            }
        }
        let body = match current {
            None => div().child("No matching settings"),
            Some(Page::Appearance) => self.appearance(cx),
            Some(Page::Layout) => self.layout_page(cx),
            Some(Page::Shortcuts) => self.shortcuts_page(cx),
            Some(Page::Project) => v_flex()
                .child(self.kage_page(Page::Project, cx))
                .child(self.project_extras(cx)),
            Some(page) => self.kage_page(page, cx),
        };
        v_flex()
            .size_full()
            .child(
                h_flex()
                    .h(px(44.))
                    .border_b_1()
                    .border_color(t.border)
                    .flex_none()
                    .px_5()
                    .justify_between()
                    .child(
                        div()
                            .typeset(TITLE2)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Settings"),
                    )
                    .child(
                        Button::new("settings-close")
                            .ghost()
                            .small()
                            .icon(IconName::Close)
                            .tooltip("Close settings")
                            .accessibility_label("Close settings")
                            .on_click(cx.listener(|app, _, w, cx| app.dismiss(w, cx))),
                    ),
            )
            .child(
                h_flex()
                    .items_stretch()
                    .flex_1()
                    .min_h_0()
                    .child(sidebar)
                    .child(
                        div()
                            .id("settings-scroll")
                            .flex_1()
                            .min_w_0()
                            .bg(t.popover)
                            .overflow_y_scroll()
                            .px_5()
                            .py_3()
                            .child(body),
                    ),
            )
            .child(
                h_flex()
                    .px_4()
                    .py_3()
                    .gap_4()
                    .border_t_1()
                    .border_color(t.border)
                    .flex_none()
                    .child(
                        self.button("reset-all", "Reset preferences")
                            .tooltip("Reset the user-interface preferences (Kage settings are untouched)")
                            .on_click(cx.listener(|app, _, w, cx| app.reset(w, cx))),
                    )
                    .child(
                        div()
                            .flex_1()
                            .text_color(if self.store.status.starts_with("Not saved") {
                                t.warning
                            } else {
                                t.muted_foreground
                            })
                            .child(self.store.status.clone()),
                    )
                    .child(self.close_button(cx).primary().min_w(px(84.))),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn list_keys_have_pages() {
        let expected = [
            ("oast.domains", Page::Collaborator),
            ("net.passthrough", Page::Proxy),
            ("net.intercept_only", Page::Proxy),
            ("net.ca_certs", Page::Connections),
            ("net.routes", Page::Connections),
            ("net.dns_overrides", Page::Connections),
            ("scan.disabled", Page::Scanner),
            ("scan.filters", Page::Scanner),
            ("authz.cred_headers", Page::Scanner),
            ("pools", Page::Pools),
        ];
        for (key, _) in kage_settings::LIST_KEYS {
            let page = expected.iter().find(|(k, _)| *k == key).map(|(_, p)| *p);
            assert_eq!(Some(page_of(key)), page, "{key}");
        }
    }
}

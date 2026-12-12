use super::*;
use gpui::{
    base::SelectableText,
    component::{ResizableState, resizable_panel, v_resizable},
};

#[derive(Default)]
pub(super) struct Uptime {
    start: i64,
    at: i64,
    ticker: Option<Task<()>>,
}

impl Uptime {
    pub(super) fn sync(&mut self, connection: &Connection, cx: &mut Context<Self>) {
        self.ticker = None;
        if let Some(info) = &connection.info {
            self.start = info.started_at;
            self.at = connection.frozen_at;
            if connection.state == ConnectionState::Connected {
                self.at = now();
                self.ticker = Some(cx.spawn(async move |this, cx| {
                    loop {
                        cx.background_executor().timer(Duration::from_secs(1)).await;
                        if this
                            .update(cx, |clock, cx| {
                                clock.at = now();
                                cx.notify();
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                }));
            }
        }
        cx.notify();
    }
}

fn duration(seconds: i64) -> String {
    let s = seconds.max(0);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

impl Render for Uptime {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div().child(duration(self.at.saturating_sub(self.start)))
    }
}

fn dot(color: Hsla) -> Div {
    div().flex_none().size(px(7.)).rounded_full().bg(color)
}

fn meta(cx: &App) -> Div {
    div()
        .text_size(px(11.))
        .line_height(px(14.))
        .text_color(cx.theme().muted_foreground)
}

fn pane(m: Metrics, title: &'static str, action: Button, cx: &App) -> Div {
    let t = cx.theme();
    v_flex()
        .size_full()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .bg(t.secondary)
        .border_1()
        .border_color(t.border)
        .in_focus(|el| el.border(px(1.5)).border_color(t.ring))
        .child(
            h_flex()
                .h(m.control + px(14.))
                .flex_none()
                .px_3()
                .gap_2()
                .border_b_1()
                .border_color(t.border)
                .child(
                    div()
                        .flex_1()
                        .text_size(px(15.))
                        .line_height(px(20.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.primary)
                        .child(title),
                )
                .child(action),
        )
}

impl Desktop {
    pub(super) fn lockup(&self) -> Div {
        h_flex()
            .gap_2()
            .child(self.brand.mark(self.metrics, true))
            .child(
                div()
                    .text_size(px(19.))
                    .font_weight(FontWeight::BOLD)
                    .child("KAGE"),
            )
    }

    fn title(&self, cx: &App) -> TitleBar {
        let mut title = TitleBar::new().h(self.metrics.title).pr_2();
        if let Some(overlay) = self.overlay {
            let name = match overlay {
                Overlay::Launcher => "Select Project",
                Overlay::Palette => "Command Palette",
                Overlay::Settings => "Settings",
                Overlay::Health => "Daemon details",
                Overlay::About => "About Kage",
            };
            return title.child(
                div()
                    .flex_1()
                    .mr(px(72.))
                    .text_center()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!(
                        "Kage Desktop v{} — {name}",
                        env!("CARGO_PKG_VERSION")
                    )),
            );
        }
        if let Some(path) = &self.connection.project {
            title = title
                .child(
                    h_flex()
                        .gap_1()
                        .min_w_0()
                        .child(
                            Button::new("about")
                                .ghost()
                                .xsmall()
                                .accessibility_label("About Kage")
                                .tooltip("About Kage")
                                .child(self.brand.mark(self.metrics, false))
                                .on_click(dispatch(About)),
                        )
                        .child(
                            Button::new("switcher")
                                .small()
                                .ghost()
                                .tooltip(path.display().to_string())
                                .accessibility_label("Switch project")
                                .on_click(dispatch(SwitchProject))
                                .child(div().max_w(px(280.)).truncate().child(project::name(path)))
                                .child(
                                    Icon::new(IconName::ChevronDown)
                                        .xsmall()
                                        .text_color(self.metrics.icon),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_center()
                        .truncate()
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("Kage Desktop v{}", env!("CARGO_PKG_VERSION"))),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            self.button("commands", "Command Palette")
                                .icon(IconName::SquareTerminal)
                                .ghost()
                                .child(meta(cx).child("⌘K"))
                                .on_click(dispatch(Palette)),
                        )
                        .child(
                            self.button("settings", "Settings")
                                .ghost()
                                .icon(IconName::Settings)
                                .tooltip("Settings  ⌘,")
                                .on_click(dispatch(OpenSettings)),
                        ),
                );
        }
        title
    }

    fn state(&self, cx: &App) -> (&'static str, Hsla) {
        let t = cx.theme();
        match self.connection.state {
            ConnectionState::Connecting => ("Connecting…", t.info),
            ConnectionState::Connected => ("Connected", t.success),
            ConnectionState::Reconnecting => ("Reconnecting…", t.warning),
            ConnectionState::Blocked(_) => ("Blocked", t.danger),
        }
    }

    fn banner(&self) -> Option<String> {
        match self.connection.state {
            ConnectionState::Reconnecting if self.connection.info.is_none() => {
                Some("Waiting for kaged…".into())
            }
            ConnectionState::Reconnecting => {
                Some("Connection to kaged lost — reconnecting automatically…".into())
            }
            ConnectionState::Blocked(err) => Some(err.message()),
            _ => None,
        }
    }

    fn copy_value(&self, id: &'static str, label: &'static str, value: String, cx: &App) -> Div {
        let text = value.clone();
        h_flex()
            .min_w_0()
            .gap_2()
            .child(
                div()
                    .id(id)
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(SelectableText::new(id, value.clone()))
                    .tooltip(move |w, cx| Tooltip::new(text.clone()).build(w, cx)),
            )
            .child(
                Button::new((id, 1usize))
                    .ghost()
                    .xsmall()
                    .icon(IconName::Copy)
                    .tooltip(label)
                    .accessibility_label(label)
                    .on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(value.clone()))
                    }),
            )
            .text_color(cx.theme().accent_foreground)
    }

    fn project(&self, path: &Path, cx: &App) -> Div {
        let t = cx.theme();
        pane(
            self.metrics,
            "Project",
            self.button("switch", "Switch project…")
                .on_click(dispatch(SwitchProject)),
            cx,
        )
        .child(
            v_flex()
                .id("project-scroll")
                .flex_1()
                .overflow_y_scroll()
                .p_3()
                .gap_3()
                .child(
                    v_flex()
                        .gap_1()
                        .child(div().font_weight(FontWeight::BOLD).child("Name"))
                        .child(
                            div().text_size(t.font_size).line_height(px(24.)).child(
                                self.copy_value("name", "Copy name", project::name(path), cx),
                            ),
                        ),
                )
                .child(
                    v_flex()
                        .gap_1()
                        .child(div().font_weight(FontWeight::BOLD).child("Data directory"))
                        .child(
                            div()
                                .font_family(t.mono_font_family.clone())
                                .text_size(t.mono_font_size)
                                .child(self.copy_value(
                                    "path",
                                    "Copy path",
                                    path.display().to_string(),
                                    cx,
                                )),
                        ),
                ),
        )
    }

    pub(super) fn daemon_data(&self, cx: &App) -> Div {
        let (label, color) = self.state(cx);
        let t = cx.theme();
        let stale = self.connection.state != ConnectionState::Connected;
        let row = |index: usize, label: &'static str, value: AnyElement| {
            h_flex()
                .flex_none()
                .h(self.metrics.row)
                .px(px(8.))
                .bg(if index.is_multiple_of(2) {
                    t.background
                } else {
                    t.table_even
                })
                .child(
                    div()
                        .w(px(110.))
                        .flex_none()
                        .text_color(t.foreground)
                        .child(label),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(t.mono_font_family.clone())
                        .text_size(t.mono_font_size)
                        .child(value),
                )
        };
        v_flex()
            .min_w_0()
            .child(
                h_flex()
                    .gap_2()
                    .h(px(32.))
                    .mb_2()
                    .child(dot(color))
                    .child(
                        div()
                            .text_color(t.accent_foreground)
                            .text_size(t.font_size)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(label),
                    )
                    .when(stale && self.connection.info.is_some(), |el| {
                        el.child(meta(cx).child("Last connected"))
                    }),
            )
            .when_some(self.banner(), |el, banner| {
                el.child(
                    div()
                        .flex_none()
                        .rounded(px(6.))
                        .mb_2()
                        .p_3()
                        .bg(color.alpha(0.13))
                        .child(banner),
                )
            })
            .when_some(self.connection.info.as_ref(), |el, info| {
                el.child(
                    h_flex()
                        .h(self.metrics.row)
                        .px(px(8.))
                        .bg(t.table_head)
                        .child(
                            div()
                                .w(px(110.))
                                .border_r_1()
                                .border_color(t.input)
                                .child("Property"),
                        )
                        .child(div().pl_2().child("Value")),
                )
                .child(row(0, "PID", info.pid.to_string().into_any_element()))
                .child(row(1, "Version", info.version.clone().into_any_element()))
                .child(row(
                    2,
                    "Protocol",
                    info.protocol.to_string().into_any_element(),
                ))
                .child(row(3, "Mode", info.mode.clone().into_any_element()))
                .child(row(
                    4,
                    "Socket",
                    self.copy_value(
                        "socket",
                        "Copy socket path",
                        info.socket.display().to_string(),
                        cx,
                    )
                    .into_any_element(),
                ))
                .child(row(5, "Uptime", self.uptime.clone().into_any_element()))
            })
    }

    fn dashboard(&self, path: &Path, cx: &App) -> Div {
        h_flex()
            .size_full()
            .items_stretch()
            .gap(self.metrics.gutter)
            .child(
                div()
                    .w(relative(0.4))
                    .min_w_0()
                    .child(self.project(path, cx)),
            )
            .child(
                div().flex_1().min_w_0().child(
                    pane(
                        self.metrics,
                        "Daemon",
                        self.button("reconnect", "Reconnect")
                            .icon(IconName::RefreshCw)
                            .on_click(dispatch(Reconnect)),
                        cx,
                    )
                    .child(
                        div()
                            .id("daemon-scroll")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .px_3()
                            .py_1()
                            .child(self.daemon_data(cx)),
                    ),
                ),
            )
    }

    fn drawer(&self, cx: &Context<Self>) -> Div {
        let events = &self.connection.events;
        let rows = events.filtered(self.level, &self.filter.read(cx).value());
        let m = self.metrics;
        let owner = cx.entity();
        let count = rows.len();
        let levels = [
            None,
            Some(Level::Info),
            Some(Level::Warning),
            Some(Level::Error),
        ];
        let filters = levels.into_iter().enumerate().map(|(i, level)| {
            self.button(("level", i), ["All", "Info", "Warning", "Error"][i])
                .ghost()
                .selected(self.level == level)
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.level = level;
                    cx.notify();
                }))
        });
        let table = uniform_list("events", count, move |range, _, cx| {
            let app = owner.read(cx);
            let t = cx.theme();
            range
                .filter_map(|i| {
                    let event = app.connection.events.rows.get(rows[i])?;
                    let color = match event.level {
                        Level::Info => t.info,
                        Level::Warning => t.warning,
                        Level::Error => t.danger,
                    };
                    Some(
                        h_flex()
                            .w_full()
                            .h(m.row)
                            .when(i % 2 == 1, |el| el.bg(t.table_even))
                            .px_3()
                            .gap_3()
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .child(div().w(px(42.)).child(event.seq.to_string()))
                            .child(
                                div()
                                    .w(px(94.))
                                    .font_family(t.mono_font_family.clone())
                                    .child(format!("{} UTC", duration(event.at % 86400))),
                            )
                            .child(
                                div()
                                    .w(px(62.))
                                    .text_color(color)
                                    .child(format!("{:?}", event.level)),
                            )
                            .child(div().flex_1().truncate().child(event.message.clone())),
                    )
                })
                .collect()
        })
        .w_full()
        .flex_1()
        .min_h_0();
        v_flex().size_full().pt(m.gutter).child(
            v_flex()
                .size_full()
                .min_h_0()
                .bg(cx.theme().background)
                .overflow_hidden()
                .border_1()
                .border_color(cx.theme().border)
                .in_focus(|el| el.border(px(1.5)).border_color(cx.theme().ring))
                .child(
                    h_flex()
                        .flex_none()
                        .h(m.control + px(12.))
                        .px_3()
                        .gap_2()
                        .bg(cx.theme().secondary)
                        .child(
                            div()
                                .mr_2()
                                .text_color(cx.theme().primary)
                                .text_size(px(15.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Event log"),
                        )
                        .children(filters)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(self.input(&self.filter, "Search events").cleanable(true)),
                        )
                        .child(self.button("clear", "Clear").ghost().on_click(cx.listener(
                            |app, _, _, cx| {
                                app.connection.events.clear();
                                cx.notify();
                            },
                        )))
                        .child(
                            Button::new("close-log")
                                .small()
                                .ghost()
                                .icon(IconName::Close)
                                .tooltip("Close Event log")
                                .accessibility_label("Close Event log")
                                .on_click(dispatch(ToggleLog)),
                        ),
                )
                .child(
                    h_flex()
                        .flex_none()
                        .h(m.row)
                        .bg(cx.theme().table_head)
                        .px_3()
                        .gap_3()
                        .child(
                            div()
                                .w(px(42.))
                                .border_r_1()
                                .border_color(cx.theme().input)
                                .child("#"),
                        )
                        .child(
                            div()
                                .w(px(94.))
                                .border_r_1()
                                .border_color(cx.theme().input)
                                .child("Time"),
                        )
                        .child(
                            div()
                                .w(px(62.))
                                .border_r_1()
                                .border_color(cx.theme().input)
                                .child("Level"),
                        )
                        .child("Message"),
                )
                .when(count == 0, |el| {
                    el.child(
                        h_flex()
                            .flex_1()
                            .justify_center()
                            .child(if events.rows.is_empty() {
                                "No connection events"
                            } else {
                                "No matching events"
                            }),
                    )
                })
                .when(count > 0, |el| el.child(table)),
        )
    }

    fn status(&self, cx: &Context<Self>) -> Div {
        let events = &self.connection.events;
        let (label, color) = self.state(cx);
        let m = self.metrics;
        let warning = self
            .settings
            .theme_error
            .as_ref()
            .or(self.settings.logo_error.as_ref())
            .map(String::as_str)
            .or_else(|| {
                self.store
                    .status
                    .starts_with("Not saved")
                    .then_some(self.store.status.as_str())
            });
        h_flex()
            .flex_none()
            .h(m.status)
            .bg(cx.theme().secondary)
            .px(m.gutter)
            .gap_2()
            .text_size(px(11.))
            .line_height(px(14.))
            .child(
                Button::new("log")
                    .xsmall()
                    .ghost()
                    .icon(IconName::PanelBottom)
                    .label(format!("Event log ({})", events.rows.len()))
                    .when(events.unread, |b| b.child(dot(cx.theme().primary)))
                    .tooltip("Toggle Event log  ⌘⇧E")
                    .on_click(dispatch(ToggleLog)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(cx.theme().warning)
                    .children(warning.map(str::to_owned)),
            )
            .child(
                Button::new("health")
                    .xsmall()
                    .ghost()
                    .rounded_full()
                    .bg(color.alpha(0.12))
                    .accessibility_label("Daemon details")
                    .child(dot(color))
                    .child(label)
                    .on_click(dispatch(Health)),
            )
    }

    fn shell(&self, window: &Window, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let mut el = v_flex().size_full().child(self.title(cx));
        if let Some(path) = &self.connection.project {
            let dashboard = self.dashboard(path, cx);
            let content = if self.connection.events.open {
                let height = window.viewport_size().height - m.title - m.tab - m.status - m.gutter;
                let fraction = self.store.prefs.drawer_fraction;
                v_resizable("split")
                    .child(
                        resizable_panel()
                            .size(height * (1. - fraction))
                            .size_range(height * 0.3..height * 0.8)
                            .child(dashboard),
                    )
                    .child(
                        resizable_panel()
                            .size(height * fraction)
                            .size_range(height * 0.2..height * 0.7)
                            .child(animate(self.drawer(cx), "drawer-enter", cx)),
                    )
                    .on_resize(cx.listener(|app, state: &Entity<ResizableState>, _, cx| {
                        let state = state.read(cx);
                        if let Some(&height) = state.sizes().get(1) {
                            app.store.prefs.drawer_fraction =
                                (height / state.container_size()).clamp(0.2, 0.7);
                            app.store.queue();
                            cx.notify();
                        }
                    }))
                    .into_any_element()
            } else {
                dashboard.into_any_element()
            };
            el = el
                .child(
                    h_flex()
                        .h(m.tab)
                        .px(m.gutter)
                        .flex_none()
                        .bg(t.tab_bar)
                        .border_b_1()
                        .border_color(t.border)
                        .child(
                            div()
                                .h_full()
                                .flex()
                                .items_center()
                                .border_b_2()
                                .border_color(t.primary)
                                .px_1()
                                .child(
                                    self.button("dashboard", "Dashboard")
                                        .ghost()
                                        .on_click(dispatch(Dashboard)),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .mx(m.gutter)
                        .mt(m.gutter)
                        .child(content),
                )
                .child(self.status(cx));
        }
        self.shell_actions(el, cx)
    }
}

impl Render for Desktop {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        div()
            .relative()
            .size_full()
            .bg(t.secondary)
            .text_color(t.foreground)
            .font_family(t.font_family.clone())
            .text_size(t.font_size)
            .line_height(px(18.).max(t.font_size + px(3.)))
            .child(self.shell(window, cx))
            .when_some(self.overlay, |el, kind| {
                el.child(self.overlay(kind, window, cx))
            })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn future_start_clamps_to_zero() {
        assert_eq!(super::duration(-1), "00:00:00");
        assert_eq!(super::duration(90061), "25:01:01");
    }
}

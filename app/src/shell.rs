use super::*;
use gpui::{
    base::SelectableText,
    component::{ResizableState, h_resizable, resizable_panel, switch::Switch, v_resizable},
};

fn state_color(state: &str, cx: &App) -> Hsla {
    let t = cx.theme();
    match state {
        "running" => t.info,
        "paused" => t.warning,
        "done" => t.success,
        "failed" | "error" => t.danger,
        _ => t.muted_foreground,
    }
}

fn severity_color(severity: &str, cx: &App) -> Hsla {
    let t = cx.theme();
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => t.danger,
        "medium" => t.warning,
        "low" => t.info,
        _ => t.muted_foreground,
    }
}

/// Critical/high 3, medium 2, low 1, anything else 0.
fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// A pill holding a count, for status bar buttons.
fn count_badge(n: usize, fg: Hsla, bg: Hsla) -> Div {
    div()
        .flex_none()
        .h(px(16.))
        .min_w(px(18.))
        .px(px(5.))
        .rounded_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(bg)
        .text_color(fg)
        .text_size(px(10.5))
        .font_weight(FontWeight::SEMIBOLD)
        .child(n.to_string())
}

fn title_case(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

const SEVERITIES: [(&str, Option<&str>); 6] = [
    ("All", None),
    ("Critical", Some("critical")),
    ("High", Some("high")),
    ("Medium", Some("medium")),
    ("Low", Some("low")),
    ("Info", Some("info")),
];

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

pub(super) fn dot(color: Hsla) -> Div {
    div().flex_none().size(px(7.)).rounded_full().bg(color)
}

fn meta(cx: &App) -> Div {
    div()
        .typeset(CAPTION)
        .text_color(cx.theme().muted_foreground)
}

fn pane(m: Metrics, title: &'static str, action: Button, cx: &App) -> Div {
    let t = cx.theme();
    island_frame(m, cx).child(
        h_flex()
            .h(m.control + px(14.))
            .flex_none()
            .px_3()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .typeset(TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.foreground)
                    .child(title),
            )
            .child(action),
    )
}

/// An island whose outline shows the focus ring while focus is inside it.
fn island_frame(m: Metrics, cx: &App) -> Div {
    let t = cx.theme();
    v_flex()
        .size_full()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .rounded(m.island)
        .bg(t.background)
        .border_1()
        .border_color(transparent_black())
        .in_focus(|el| el.border_color(t.ring))
}

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum TargetTab {
    #[default]
    SiteMap,
    Scope,
    Issues,
}

impl Desktop {
    pub(super) fn lockup(&self) -> Div {
        h_flex()
            .gap_2()
            .child(self.brand.mark(self.metrics, true))
            .child(
                div()
                    .typeset(TITLE2)
                    .font_weight(FontWeight::BOLD)
                    .child("KAGE"),
            )
    }

    fn title(&self, cx: &App) -> TitleBar {
        let mut title = TitleBar::new().h(self.metrics.title).pr_2();
        if let Some(overlay) = self.overlay {
            let name = match overlay {
                Overlay::Launcher if self.launcher.step == launcher::Step::Configuration => {
                    "Session Configuration"
                }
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
                        .gap_2()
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
                                .child(
                                    div()
                                        .max_w(px(280.))
                                        .truncate()
                                        .child(project::display_name(path)),
                                )
                                .child(
                                    Icon::new(IconName::ChevronDown)
                                        .xsmall()
                                        .text_color(self.metrics.icon),
                                ),
                        )
                        .children(self.proxy_pill(cx))
                        .children(self.scope_pill(cx)),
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

    pub(super) fn property_row(
        &self,
        index: usize,
        label: &'static str,
        value: impl IntoElement,
        cx: &App,
    ) -> Div {
        let t = cx.theme();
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
    }

    fn property_head(&self, cx: &App) -> Div {
        let t = cx.theme();
        h_flex()
            .flex_none()
            .h(self.metrics.row)
            .px(px(8.))
            .bg(t.table_head)
            .child(
                div()
                    .w(px(110.))
                    .flex_none()
                    .border_r_1()
                    .border_color(t.input)
                    .child("Property"),
            )
            .child(div().pl_2().child("Value"))
    }

    pub(super) fn daemon_data(&self, cx: &App) -> Div {
        let (label, color) = self.state(cx);
        let t = cx.theme();
        let stale = self.connection.state != ConnectionState::Connected;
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
            .child(self.property_head(cx))
            .when_some(self.connection.project.as_ref(), |el, path| {
                el.child(self.property_row(
                    0,
                    "Project",
                    self.copy_value("path", "Copy path", path.display().to_string(), cx),
                    cx,
                ))
            })
            .when_some(self.connection.info.as_ref(), |el, info| {
                el.child(self.property_row(1, "Proxy", info.proxy_addr.clone(), cx))
                    .child(self.property_row(2, "PID", info.pid.to_string(), cx))
                    .child(self.property_row(3, "Version", info.version.clone(), cx))
                    .child(self.property_row(4, "Protocol", info.protocol.to_string(), cx))
                    .child(self.property_row(5, "Mode", info.mode.clone(), cx))
                    .child(self.property_row(
                        6,
                        "Socket",
                        self.copy_value(
                            "socket",
                            "Copy socket path",
                            info.socket.display().to_string(),
                            cx,
                        ),
                        cx,
                    ))
                    .child(self.property_row(7, "Uptime", self.uptime.clone(), cx))
            })
    }

    fn proxy_pill(&self, cx: &App) -> Option<Button> {
        let info = self.connection.info.as_ref()?;
        if info.proxy_addr.is_empty() {
            return None;
        }
        let t = cx.theme();
        let color = if self.connection.state == ConnectionState::Connected {
            t.success
        } else {
            t.muted_foreground
        };
        let addr = info.proxy_addr.trim_start_matches("http://").to_owned();
        Some(
            Button::new("proxy")
                .xsmall()
                .ghost()
                .rounded_full()
                .px_2()
                .bg(t.secondary)
                .tooltip("Proxy listener — click to copy")
                .accessibility_label("Copy proxy listener address")
                .child(dot(color))
                .child(addr.clone())
                .on_click(move |_, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(addr.clone()))
                }),
        )
    }

    fn scope_pill(&self, cx: &App) -> Option<Button> {
        let scope = self.scope.as_ref()?;
        let t = cx.theme();
        let (label, color) = if scope.enforce {
            ("Scope: Enforced", t.warning)
        } else {
            ("Scope: View only", t.muted_foreground)
        };
        Some(
            Button::new("scope")
                .xsmall()
                .ghost()
                .rounded_full()
                .px_2()
                .bg(color.alpha(0.12))
                .text_color(color)
                .tooltip(format!(
                    "{} include, {} exclude rules",
                    scope.include.len(),
                    scope.exclude.len()
                ))
                .accessibility_label(label)
                .child(label),
        )
    }

    fn progress(&self, done: i64, planned: i64, cx: &App) -> Div {
        let t = cx.theme();
        let fraction = (done as f32 / planned.max(1) as f32).clamp(0., 1.);
        div()
            .flex_none()
            .h(px(3.))
            .w_full()
            .rounded_full()
            .bg(t.border)
            .child(
                div()
                    .h_full()
                    .w(relative(fraction))
                    .rounded_full()
                    .bg(t.primary),
            )
    }

    fn tasks(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let cards = self.jobs.iter().map(|job| {
            let id = job.id;
            let selected = self.task == Some(id);
            let title = if job.label.is_empty() {
                &job.kind
            } else {
                &job.label
            };
            let hover = t.list_hover;
            v_flex()
                .id(("task", id as usize))
                .flex_none()
                .px_3()
                .py_2()
                .gap_1()
                .border_b_1()
                .border_color(t.border)
                .cursor_pointer()
                .when(selected, |el| el.bg(t.list_active))
                .when(!selected, |el| el.hover(move |el| el.bg(hover)))
                .child(
                    div()
                        .truncate()
                        .font_weight(FontWeight::BOLD)
                        .child(format!("#{id}. {title}")),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(dot(state_color(&job.state, cx)))
                        .child(meta(cx).child(format!("{} · {}", job.kind, job.state))),
                )
                .when(job.planned > 0, |el| {
                    el.child(self.progress(job.done, job.planned, cx))
                })
                .on_click(cx.listener(move |app, _, _, cx| app.select_task(id, cx)))
        });
        let empty = if self.api.is_none() && self.jobs.is_empty() {
            Some("Waiting for kaged…")
        } else if self.jobs.is_empty() {
            Some("No tasks yet. Tasks started from the kage CLI or agents appear here.")
        } else {
            None
        };
        pane(
            self.metrics,
            "Tasks",
            self.button("refresh-live", "Refresh")
                .ghost()
                .icon(IconName::RefreshCw)
                .tooltip("Reload tasks, issues and scope")
                .on_click(dispatch(RefreshLive)),
            cx,
        )
        .child(
            v_flex()
                .id("tasks-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .when_some(empty, |el, text| {
                    el.child(div().p_3().text_color(t.muted_foreground).child(text))
                })
                .children(cards),
        )
    }

    fn task_detail(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let pane = pane(
            self.metrics,
            "Task",
            self.button("daemon-details", "Daemon details")
                .on_click(dispatch(Health)),
            cx,
        );
        let Some(id) = self.task else {
            return pane.child(
                div()
                    .p_3()
                    .text_color(t.muted_foreground)
                    .child("Select a task to see its progress and result."),
            );
        };
        let detail = self.task_detail.as_ref();
        let job = self
            .jobs
            .iter()
            .find(|j| j.id == id)
            .cloned()
            .or_else(|| detail.and_then(|d| serde_json::from_value(d.clone()).ok()))
            .unwrap_or_default();
        let title = if job.label.is_empty() {
            job.kind.clone()
        } else {
            job.label.clone()
        };
        let color = state_color(&job.state, cx);
        let count = |key: &str| {
            detail
                .and_then(|d| d.get(key))
                .and_then(Value::as_i64)
                .map_or_else(|| "—".to_owned(), |n| n.to_string())
        };
        let progress = if job.planned > 0 {
            format!("{} / {}", job.done, job.planned)
        } else {
            job.done.to_string()
        };
        let result = detail
            .and_then(|d| d.get("result"))
            .filter(|r| !r.is_null())
            .map(|r| serde_json::to_string_pretty(r).unwrap_or_default());
        pane.child(
            v_flex()
                .id("task-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_3()
                .gap_3()
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .typeset(TITLE)
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!("#{id}. {title}")),
                        )
                        .child(
                            h_flex()
                                .flex_none()
                                .gap_1()
                                .px_2()
                                .rounded_full()
                                .bg(color.alpha(0.13))
                                .child(dot(color))
                                .child(meta(cx).child(job.state.clone())),
                        ),
                )
                .child(
                    v_flex()
                        .child(self.property_head(cx))
                        .child(self.property_row(0, "Kind", job.kind.clone(), cx))
                        .child(self.property_row(1, "State", job.state.clone(), cx))
                        .child(
                            self.property_row(
                                2,
                                "Progress",
                                h_flex()
                                    .gap_3()
                                    .child(progress)
                                    .when(job.planned > 0, |el| {
                                        el.child(div().w(px(160.)).child(self.progress(
                                            job.done,
                                            job.planned,
                                            cx,
                                        )))
                                    }),
                                cx,
                            ),
                        )
                        .child(self.property_row(
                            3,
                            "Created",
                            events::local_time(job.created, "%b %-d, %Y %H:%M:%S"),
                            cx,
                        ))
                        .child(self.property_row(
                            4,
                            "Finished",
                            events::local_time(job.finished, "%b %-d, %Y %H:%M:%S"),
                            cx,
                        ))
                        .child(self.property_row(
                            5,
                            "Error",
                            if job.error.is_empty() {
                                "—".to_owned()
                            } else {
                                job.error.clone()
                            },
                            cx,
                        ))
                        .child(self.property_row(6, "Rows", count("rows"), cx))
                        .child(self.property_row(7, "Anomalies", count("anomalies"), cx)),
                )
                .when_some(result, |el, result| {
                    el.child(div().font_weight(FontWeight::BOLD).child("Result"))
                        .child(
                            div()
                                .id("task-result")
                                .flex_none()
                                .max_h(px(240.))
                                .overflow_y_scroll()
                                .p_2()
                                .bg(t.background)
                                .border_1()
                                .border_color(t.border)
                                .font_family(t.mono_font_family.clone())
                                .text_size(t.mono_font_size)
                                .child(SelectableText::new("task-result-text", result)),
                        )
                }),
        )
    }

    fn dashboard(&self, cx: &Context<Self>) -> Div {
        let m = self.metrics;
        div().size_full().child(
            h_resizable("dashboard")
                .child(
                    resizable_panel()
                        .size(px(260.))
                        .size_range(px(180.)..px(360.))
                        .child(div().size_full().pr(m.gutter).child(self.tasks(cx))),
                )
                .child(resizable_panel().child(self.task_detail(cx))),
        )
    }

    fn event_log(&self, cx: &Context<Self>) -> Div {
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
                            .typeset(CALLOUT)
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
                            .child(div().w(px(110.)).truncate().child(event.kind.clone()))
                            .child(div().flex_1().truncate().child(event.message.clone())),
                    )
                })
                .collect()
        })
        .w_full()
        .flex_1()
        .min_h_0();
        v_flex().size_full().pt(m.gutter).child(
            island_frame(m, cx)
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
                                .text_color(cx.theme().foreground)
                                .typeset(TITLE)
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
                        .child(
                            div()
                                .w(px(110.))
                                .border_r_1()
                                .border_color(cx.theme().input)
                                .child("Type"),
                        )
                        .child("Message"),
                )
                .when(count == 0, |el| {
                    el.child(
                        h_flex()
                            .flex_1()
                            .justify_center()
                            .child(if events.rows.is_empty() {
                                "No events"
                            } else {
                                "No matching events"
                            }),
                    )
                })
                .when(count > 0, |el| el.child(table)),
        )
    }

    fn issue_detail(&self, cx: &App) -> Div {
        let t = cx.theme();
        let Some(detail) = &self.issue_detail else {
            return v_flex()
                .p_3()
                .text_color(t.muted_foreground)
                .child(if self.issue.is_some() {
                    "Loading…"
                } else {
                    "Select an issue."
                });
        };
        let issue = &detail.issue;
        let section = |label: &'static str, value: &str, mono: bool| {
            (!value.is_empty()).then(|| {
                v_flex()
                    .gap_1()
                    .child(div().font_weight(FontWeight::BOLD).child(label))
                    .child(
                        div()
                            .when(mono, |el| {
                                el.font_family(t.mono_font_family.clone())
                                    .text_size(t.mono_font_size)
                            })
                            .child(SelectableText::new(
                                SharedString::from(format!("issue-{label}")),
                                value.to_owned(),
                            )),
                    )
            })
        };
        v_flex()
            .p_3()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_none()
                            .px_2()
                            .rounded_full()
                            .bg(severity_color(&issue.sev, cx).alpha(0.15))
                            .text_color(severity_color(&issue.sev, cx))
                            .child(title_case(&issue.sev)),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(format!("#{}. {}", issue.id, issue.title)),
                    ),
            )
            .child(meta(cx).child(format!(
                "{} · {} · {}{}",
                if issue.host.is_empty() {
                    "no host"
                } else {
                    &issue.host
                },
                issue.source,
                issue.state,
                issue
                    .cwe
                    .as_ref()
                    .map(|c| format!(" · CWE-{c}"))
                    .unwrap_or_default()
            )))
            .children(section("URL", &detail.url, true))
            .children(section("Confidence", &detail.confidence, false))
            .children(section("Detail", live::unfence(&detail.detail), false))
            .children(section("Evidence", live::unfence(&detail.evidence), true))
            .children(section("Remediation", &detail.remediation, false))
            .children(section("Note", &detail.note, false))
    }

    /// All issues; `closable` in the drawer (Target › Issues has no close button).
    fn issues_panel(&self, closable: bool, window: &Window, cx: &Context<Self>) -> Div {
        let m = self.metrics;
        let t = cx.theme();
        let rows = live::filter_issues(
            &self.issues,
            self.severity,
            &self.issue_filter.read(cx).value(),
        );
        let count = rows.len();
        let owner = cx.entity();
        let selected = self.issue;
        let pills = SEVERITIES.iter().enumerate().map(|(i, &(label, sev))| {
            self.button(("severity", i), label)
                .ghost()
                .selected(self.severity == sev)
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.severity = sev;
                    cx.notify();
                }))
        });
        let table = uniform_list("issues", count, move |range, _, cx| {
            let app = owner.read(cx);
            let t = cx.theme();
            range
                .filter_map(|i| {
                    let issue = app.issues.get(rows[i])?;
                    let id = issue.id;
                    let active = selected == Some(id);
                    let owner = owner.clone();
                    let hover = t.list_hover;
                    Some(
                        h_flex()
                            .id(("issue", i))
                            .w_full()
                            .h(m.row)
                            .when(i % 2 == 1, |el| el.bg(t.table_even))
                            .when(active, |el| el.bg(t.list_active))
                            .when(!active, |el| el.hover(move |el| el.bg(hover)))
                            .cursor_pointer()
                            .px_3()
                            .gap_3()
                            .typeset(CALLOUT)
                            .child(
                                div()
                                    .w(px(64.))
                                    .flex_none()
                                    .text_color(severity_color(&issue.sev, cx))
                                    .child(title_case(&issue.sev)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .child(issue.title.clone()),
                            )
                            .child(
                                div()
                                    .w(px(110.))
                                    .flex_none()
                                    .truncate()
                                    .child(issue.host.clone()),
                            )
                            .child(
                                div()
                                    .w(px(60.))
                                    .flex_none()
                                    .truncate()
                                    .child(issue.source.clone()),
                            )
                            .child(
                                div()
                                    .w(px(70.))
                                    .flex_none()
                                    .truncate()
                                    .child(issue.state.clone()),
                            )
                            .child(
                                div()
                                    .w(px(44.))
                                    .flex_none()
                                    .truncate()
                                    .child(issue.cwe.clone().unwrap_or_default()),
                            )
                            .on_click(move |_, _, cx| {
                                owner.update(cx, |app, cx| app.select_issue(id, cx))
                            }),
                    )
                })
                .collect()
        })
        .w_full()
        .flex_1()
        .min_h_0();
        let head = |label: &'static str, width: Option<f32>| {
            div()
                .when_some(width, |el, w| el.w(px(w)).flex_none())
                .when(width.is_none(), |el| el.flex_1().min_w_0())
                .border_r_1()
                .border_color(t.input)
                .child(label)
        };
        let list = v_flex()
            .size_full()
            .min_h_0()
            .child(
                h_flex()
                    .flex_none()
                    .h(m.row)
                    .bg(t.table_head)
                    .px_3()
                    .gap_3()
                    .child(head("Severity", Some(64.)))
                    .child(head("Issue", None))
                    .child(head("Host", Some(110.)))
                    .child(head("Source", Some(60.)))
                    .child(head("State", Some(70.)))
                    .child(div().w(px(44.)).flex_none().child("CWE")),
            )
            .when(count == 0, |el| {
                el.child(
                    h_flex()
                        .flex_1()
                        .justify_center()
                        .child(if self.issues.is_empty() {
                            "No issues"
                        } else {
                            "No matching issues"
                        }),
                )
            })
            .when(count > 0, |el| el.child(table));
        let width = window.viewport_size().width - m.gutter * 2.;
        island_frame(m, cx)
            .child(
                h_flex()
                    .flex_none()
                    .h(m.control + px(12.))
                    .px_3()
                    .gap_2()
                    .bg(t.secondary)
                    .child(
                        div()
                            .mr_2()
                            .text_color(t.foreground)
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("All issues"),
                    )
                    .children(pills)
                    .child(
                        div().flex_1().min_w_0().child(
                            self.input(&self.issue_filter, "Search issues")
                                .cleanable(true),
                        ),
                    )
                    .when(closable, |el| {
                        el.child(
                            Button::new("close-issues")
                                .small()
                                .ghost()
                                .icon(IconName::Close)
                                .tooltip("Close All issues")
                                .accessibility_label("Close All issues")
                                .on_click(dispatch(ToggleIssues)),
                        )
                    }),
            )
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable(if closable {
                        "issues-split"
                    } else {
                        "target-issues-split"
                    })
                    .child(
                        resizable_panel()
                            .size(width * 0.55)
                            .size_range(width * 0.3..width * 0.75)
                            .child(list),
                    )
                    .child(
                        resizable_panel().child(
                            div()
                                .id(if closable {
                                    "issue-detail"
                                } else {
                                    "target-issue-detail"
                                })
                                .size_full()
                                .border_l_1()
                                .border_color(t.border)
                                .overflow_y_scroll()
                                .child(self.issue_detail(cx)),
                        ),
                    ),
                ),
            )
    }

    fn status(&self, cx: &Context<Self>) -> Div {
        let events = &self.connection.events;
        let t = cx.theme();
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
            .bg(m.frame)
            .px(m.gutter)
            .gap_2()
            .typeset(CAPTION)
            .child({
                let rows = events.rows.len();
                let (fg, bg) = if events.unread {
                    (t.primary_foreground, t.primary)
                } else {
                    (t.muted_foreground, t.muted)
                };
                Button::new("log")
                    .xsmall()
                    .ghost()
                    .selected(self.drawer == Some(Drawer::Events))
                    .icon(IconName::PanelBottom)
                    .label("Event log")
                    .accessibility_label(if events.unread {
                        format!("Event log, {rows} events, unread")
                    } else {
                        format!("Event log, {rows} events")
                    })
                    .child(count_badge(rows, fg, bg))
                    .tooltip("Toggle Event log  ⌘⇧E")
                    .on_click(dispatch(ToggleLog))
            })
            .child({
                let issues = self.issues.len();
                let worst = self.issues.iter().map(|i| severity_rank(&i.sev)).max();
                let color = match worst {
                    Some(3) => severity_color("high", cx),
                    Some(2) => severity_color("medium", cx),
                    Some(1) => severity_color("low", cx),
                    _ => t.muted_foreground,
                };
                Button::new("issues")
                    .xsmall()
                    .ghost()
                    .selected(self.drawer == Some(Drawer::Issues))
                    .accessibility_label(format!("All issues, {issues}"))
                    .child(
                        Icon::new(IconName::TriangleAlert)
                            .xsmall()
                            .text_color(color),
                    )
                    .child("Issues")
                    .child(count_badge(issues, color, color.alpha(0.15)))
                    .tooltip("Toggle All issues  ⌘⇧I")
                    .on_click(dispatch(ToggleIssues))
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(cx.theme().warning)
                    .children(warning.map(str::to_owned)),
            )
            .child(meta(cx).child(format!(
                "Jobs: {} running",
                self.jobs.iter().filter(|j| j.state == "running").count()
            )))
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

    /// Target: Site map, Scope and Issues sub-tabs.
    fn target(&self, window: &Window, cx: &Context<Self>) -> Div {
        let m = self.metrics;
        const TABS: [TargetTab; 3] = [TargetTab::SiteMap, TargetTab::Scope, TargetTab::Issues];
        let labels: Vec<SharedString> = ["Site map", "Scope", "Issues"]
            .map(SharedString::from)
            .into();
        let selected = TABS.iter().position(|&x| x == self.target_tab).unwrap_or(0);
        let body = match self.target_tab {
            TargetTab::SiteMap => self.views.sitemap.clone().into_any_element(),
            TargetTab::Scope => self.scope_panel(cx).into_any_element(),
            TargetTab::Issues => self.issues_panel(false, window, cx).into_any_element(),
        };
        v_flex()
            .size_full()
            .gap(m.gutter)
            .child(widgets::tabs(
                "target-tab",
                &labels,
                selected,
                true,
                cx,
                |app: &mut Self, i, _, cx| {
                    app.target_tab = TABS[i];
                    cx.notify();
                },
            ))
            .child(div().flex_1().min_h_0().child(body))
    }

    /// Target › Scope: enforcement and the include / exclude rules.
    fn scope_panel(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let scope = self.scope.clone().unwrap_or_default();
        let busy = self.scope_task.is_some() || self.api.is_none();
        let list = |title: &'static str, rules: &[String], exclude: bool| {
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_1()
                .child(widgets::heading(title, cx))
                .when(rules.is_empty(), |el| {
                    el.child(div().text_color(t.muted_foreground).child("No rules"))
                })
                .children(rules.iter().enumerate().map(|(i, rule)| {
                    let rule = rule.clone();
                    h_flex()
                        .h(m.row)
                        .px_2()
                        .gap_2()
                        .rounded(px(4.))
                        .when(i % 2 == 1, |el| el.bg(t.table_even))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(t.mono_font_family.clone())
                                .child(rule.clone()),
                        )
                        .child(
                            self.button(
                                (
                                    if exclude {
                                        "scope-ex-rm"
                                    } else {
                                        "scope-in-rm"
                                    },
                                    i,
                                ),
                                "Remove",
                            )
                            .ghost()
                            .disabled(busy)
                            .on_click(cx.listener(
                                move |app, _, w, cx| {
                                    app.scope_call(
                                        "scope.rm",
                                        json!({"rule": rule, "exclude": exclude}),
                                        w,
                                        cx,
                                    )
                                },
                            )),
                        )
                }))
        };
        island_frame(m, cx)
            .child(
                widgets::toolbar(cx)
                    .child(
                        Switch::new("scope-enforce")
                            .label("Enforce scope")
                            .checked(scope.enforce)
                            .disabled(busy)
                            .on_click(cx.listener(|app, on: &bool, w, cx| {
                                app.scope_call("scope.enforce", json!({"on": *on}), w, cx)
                            })),
                    )
                    .child(div().flex_1())
                    .child(widgets::label(
                        "Enforced scope blocks agent sends to out-of-scope targets.",
                        cx,
                    )),
            )
            .child(
                h_flex()
                    .flex_none()
                    .p_3()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(self.input(&self.scope_rule, "Scope rule")),
                    )
                    .child(
                        self.button(
                            "scope-kind",
                            if self.scope_exclude {
                                "Exclude"
                            } else {
                                "Include"
                            },
                        )
                        .ghost()
                        .tooltip("Add to the include or the exclude list")
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.scope_exclude = !app.scope_exclude;
                            cx.notify();
                        })),
                    )
                    .child(
                        self.button("scope-add", "Add")
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|app, _, w, cx| app.add_scope_rule(w, cx))),
                    ),
            )
            .when_some(self.scope_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                h_flex()
                    .id("scope-lists")
                    .flex_1()
                    .min_h_0()
                    .items_start()
                    .overflow_y_scroll()
                    .px_3()
                    .pb_3()
                    .gap_4()
                    .child(list("Include", &scope.include, false))
                    .child(list("Exclude", &scope.exclude, true)),
            )
    }

    pub(super) fn add_scope_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rule = self.scope_rule.read(cx).value().trim().to_owned();
        if rule.is_empty() {
            self.scope_error = Some("Enter a rule.".into());
            cx.notify();
            return;
        }
        let exclude = self.scope_exclude;
        self.scope_call(
            "scope.add",
            json!({"rule": rule, "exclude": exclude}),
            window,
            cx,
        );
    }

    /// Runs a scope edit in the read-write session; the feed refetches the scope on its
    /// `scope-edit` event.
    fn scope_call(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.scope_error = None;
        self.scope_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |app: &mut Self, result: Result<Value, String>, window, cx| {
                app.scope_task = None;
                match result {
                    Ok(_) if f == "scope.add" => fill(&app.scope_rule, "", window, cx),
                    Ok(_) => (),
                    Err(e) => app.scope_error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn shell(&self, window: &Window, cx: &Context<Self>) -> Div {
        let m = self.metrics;
        let mut el = v_flex().size_full().child(self.title(cx));
        if self.connection.project.is_some() {
            let tool = self.store.prefs.tool;
            let main = match self.views.view(tool) {
                Some(view) => view,
                None if tool == Tool::Target => self.target(window, cx).into_any_element(),
                None => self.dashboard(cx).into_any_element(),
            };
            let content = if let Some(drawer) = self.drawer {
                let drawer = match drawer {
                    Drawer::Events => self.event_log(cx),
                    Drawer::Issues => v_flex()
                        .size_full()
                        .pt(m.gutter)
                        .child(self.issues_panel(true, window, cx)),
                };
                let height = window.viewport_size().height - m.title - m.tab - m.status - m.gutter;
                let fraction = self.store.prefs.drawer_fraction;
                v_resizable("split")
                    .child(
                        resizable_panel()
                            .size(height * (1. - fraction))
                            .size_range(height * 0.3..height * 0.8)
                            .child(main),
                    )
                    .child(
                        resizable_panel()
                            .size(height * fraction)
                            .size_range(height * 0.2..height * 0.7)
                            .child(animate(drawer, "drawer-enter", cx)),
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
                main
            };
            let labels: Vec<SharedString> = Tool::ALL
                .iter()
                .map(|tool| SharedString::from(tool.label()))
                .collect();
            let selected = Tool::ALL.iter().position(|&x| x == tool).unwrap_or(0);
            el = el
                .child(
                    h_flex()
                        .id("tool-strip")
                        .h(m.tab)
                        .px(m.gutter)
                        .flex_none()
                        .bg(m.frame)
                        .overflow_x_scroll()
                        .child(widgets::tabs(
                            "tool",
                            &labels,
                            selected,
                            false,
                            cx,
                            |app: &mut Self, i, window, cx| {
                                app.select_tool(Tool::ALL[i], window, cx)
                            },
                        )),
                )
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .mx(m.gutter)
                        .mb(m.gutter)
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
            .bg(self.metrics.frame)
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

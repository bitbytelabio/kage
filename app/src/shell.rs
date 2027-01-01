use super::connection::{ConnectError, Endpoint};
use super::*;
use gpui::{
    base::SelectableText,
    component::{
        ResizableState, h_resizable,
        menu::{ContextMenuExt, PopupMenu, PopupMenuItem},
        resizable_panel,
        switch::Switch,
        v_resizable,
    },
};

pub(super) fn state_color(state: &str, cx: &App) -> Hsla {
    let t = cx.theme();
    match state {
        "running" => t.info,
        "paused" => t.warning,
        "done" => t.success,
        "failed" | "error" => t.danger,
        _ => t.muted_foreground,
    }
}

pub(super) fn severity_color(severity: &str, cx: &App) -> Hsla {
    let t = cx.theme();
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => t.danger,
        "medium" => t.warning,
        "low" => t.info,
        _ => t.muted_foreground,
    }
}

/// Critical/high 3, medium 2, low 1, anything else 0.
pub(super) fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// A pill holding a count, for status bar buttons.
pub(super) fn count_badge(n: usize, fg: Hsla, bg: Hsla) -> Div {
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

pub(super) fn duration(seconds: i64) -> String {
    let s = seconds.max(0);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

impl Render for Uptime {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div().child(duration(self.at.saturating_sub(self.start)))
    }
}

/// An Event log level's color.
fn level_color(level: Level, cx: &App) -> Hsla {
    let t = cx.theme();
    match level {
        Level::Info => t.info,
        Level::Warning => t.warning,
        Level::Error => t.danger,
    }
}

/// What ssh or the other machine printed, under the sentence that explains it.
pub(super) fn ssh_output(text: &str, cx: &App) -> Div {
    let t = cx.theme();
    div()
        .mt_1()
        .max_h(px(96.))
        .overflow_hidden()
        .font_family(t.mono_font_family.clone())
        .text_size(t.mono_font_size)
        .text_color(t.muted_foreground)
        .child(text.to_owned())
}

pub(super) fn dot(color: Hsla) -> Div {
    div().flex_none().size(px(7.)).rounded_full().bg(color)
}

pub(super) fn meta(cx: &App) -> Div {
    div()
        .typeset(CAPTION)
        .text_color(cx.theme().muted_foreground)
}

/// An island whose outline shows the focus ring while focus is inside it.
pub(super) fn island_frame(m: Metrics, cx: &App) -> Div {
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

/// A `scope.check` reply as (in scope, the sentence shown).
fn scope_verdict(v: &Value) -> (bool, String) {
    let inside = v["in_scope"].as_bool().unwrap_or(false);
    let rule = |k: &str| v[k].as_str().map(str::to_owned);
    match (
        inside,
        rule("exclude"),
        rule("include"),
        v["unset"].as_bool().unwrap_or(false),
    ) {
        (_, Some(ex), _, _) => (false, format!("Out of scope: excluded by {ex}")),
        (true, None, Some(inc), _) => (true, format!("In scope: included by {inc}")),
        (_, None, None, true) => (
            true,
            "Scope unset: views show all traffic (enforced egress needs an include rule)"
                .to_owned(),
        ),
        (true, None, None, false) => (true, "In scope".to_owned()),
        (false, None, _, _) => (false, "Out of scope: no include rule matches".to_owned()),
    }
}

/// The All issues state filter: any, then each triage state.
const ISSUE_STATE_FILTER: [&str; 6] = [
    "Any state",
    "new",
    "confirmed",
    "false_positive",
    "fixed",
    "reported",
];

/// Where the issues panel shows: its ids, its close button and its source filter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IssuesPlace {
    Drawer,
    Target,
    /// Dashboard › Live audit: passive findings only.
    Dashboard,
    /// Dashboard › a scan job: the issues it filed.
    Job(i64),
}

/// The issue detail tabs, as in Burp: the advisory and the exchange it was filed on.
#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum IssueTab {
    #[default]
    Advisory,
    Request,
    Response,
}

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum TargetTab {
    #[default]
    SiteMap,
    Scope,
    Issues,
    IssueDefs,
}

impl Desktop {
    pub(super) fn lockup(&self) -> Div {
        h_flex().gap_2().child(self.brand.mark(true)).child(
            div()
                .typeset(TITLE2)
                .font_weight(FontWeight::BOLD)
                .child("KAGE"),
        )
    }

    fn title(&self, cx: &Context<Self>) -> TitleBar {
        let mut title = TitleBar::new().h(self.metrics.title).pr_2();
        if let Some(overlay) = self.overlay {
            let name = match overlay {
                Overlay::Launcher => "Projects",
                Overlay::Palette => "Command Palette",
                Overlay::Settings => "Settings",
                Overlay::Health => "Daemon details",
                Overlay::About => "About Kage",
                Overlay::ImportSpec => "Import API definition",
                Overlay::Search => "Search",
                Overlay::ScanLaunch => "New scan",
                Overlay::NewIssue => "New issue",
                Overlay::Report => "Export report",
                Overlay::ExportPack => "Export pack",
            };
            return title.child(
                div()
                    .flex_1()
                    .mr(px(by_os!(72., 0.)))
                    .text_center()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!(
                        "Kage Proxy v{} — {name}",
                        env!("CARGO_PKG_VERSION")
                    )),
            );
        }
        if let Some(project) = &self.connection.project {
            title = title
                .child(
                    h_flex()
                        .gap_2()
                        .min_w_0()
                        .child(
                            div()
                                .id("logo")
                                .px_1()
                                .child(self.brand.mark(false))
                                .on_click(dispatch(Flare)),
                        )
                        .children(self.proxy_pill(cx))
                        .children(self.intercept_pill(cx))
                        .children(self.scope_pill(cx)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_center()
                        .truncate()
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "{} — Kage Proxy v{}",
                            project.title(),
                            env!("CARGO_PKG_VERSION")
                        )),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            self.button("commands", "Command Palette")
                                .icon(IconName::SquareTerminal)
                                .ghost()
                                .child(meta(cx).child(by_os!("⌘K", "Ctrl+K")))
                                .on_click(dispatch(Palette)),
                        )
                        .child(
                            self.button("settings", "Settings")
                                .ghost()
                                .icon(IconName::Settings)
                                .tooltip(by_os!("Settings  ⌘,", "Settings  Ctrl+,"))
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
            ConnectionState::Blocked(ConnectError::Stopped) => ("Stopped", t.muted_foreground),
            ConnectionState::Blocked(_) => ("Blocked", t.danger),
        }
    }

    fn banner(&self) -> Option<String> {
        let host = self.connection.host();
        match &self.connection.state {
            ConnectionState::Reconnecting => Some(match (host, &self.connection.problem) {
                (Some(host), Some(problem)) => format!(
                    "No connection to {host} — reconnecting automatically. {}",
                    problem.message(Some(host))
                ),
                _ if self.connection.info.is_none() => "Waiting for kaged…".into(),
                _ => "Connection to kaged lost — reconnecting automatically…".into(),
            }),
            ConnectionState::Blocked(err) => Some(err.message(host)),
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
                    .w(px(128.))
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
                    .w(px(128.))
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
                        .child(banner)
                        .children(
                            self.connection
                                .problem
                                .as_ref()
                                .and_then(ConnectError::detail)
                                .map(|detail| ssh_output(detail, cx)),
                        ),
                )
            })
            .child(self.property_head(cx))
            .when_some(self.connection.project.as_ref(), |el, site| {
                let note = match site.ssh() {
                    None => "The CLI and the app then share traffic live.".to_owned(),
                    Some(ssh) => format!(
                        "Run it in a terminal on {}. The CLI there and the app then share traffic live.",
                        ssh.host
                    ),
                };
                el.child(self.property_row(
                    0,
                    "Project",
                    self.copy_value("path", "Copy path", site.data().display().to_string(), cx),
                    cx,
                ))
                .children(
                    site.host()
                        .map(|host| self.property_row(1, "Machine", host.to_owned(), cx)),
                )
                .child(self.property_row(
                    1,
                    "Use in terminal",
                    self.copy_value(
                        "cli-env",
                        "Copy terminal command",
                        site.cli_command(),
                        cx,
                    ),
                    cx,
                ))
                .child(
                    div()
                        .px(px(8.))
                        .py_1()
                        .text_color(t.muted_foreground)
                        .child(note),
                )
            })
            .when_some(self.connection.info.as_ref(), |el, info| {
                el.child(self.property_row(2, "Proxy", info.proxy_addr.clone(), cx))
                    .child(self.property_row(3, "PID", info.pid.to_string(), cx))
                    .child(self.property_row(4, "Version", info.version.clone(), cx))
                    .child(self.property_row(5, "Protocol", info.protocol.to_string(), cx))
                    .child(self.property_row(6, "Mode", info.mode.clone(), cx))
                    .child(self.property_row(
                        7,
                        "Socket",
                        self.copy_value(
                            "socket",
                            "Copy socket path",
                            match &info.endpoint {
                                Endpoint::Socket(path) => path.display().to_string(),
                                Endpoint::Port { addr, .. } => addr.clone(),
                            },
                            cx,
                        ),
                        cx,
                    ))
                    .child(self.property_row(8, "Uptime", self.uptime.clone(), cx))
            })
    }

    fn proxy_pill(&self, cx: &App) -> Option<Button> {
        let info = self.connection.info.as_ref()?;
        if info.proxy_addr.is_empty() {
            return None;
        }
        let t = cx.theme();
        let connected = self.connection.state == ConnectionState::Connected;
        let (state_word, color) = if connected {
            ("connected", t.success)
        } else {
            ("disconnected", t.muted_foreground)
        };
        let addr = info.proxy_addr.trim_start_matches("http://").to_owned();
        let site = self.connection.project.as_ref();
        let place = match site.and_then(Site::host) {
            None => String::new(),
            Some(host) => format!(" on {host}"),
        };
        // The address is one of the other machine: what this one needs is the tunnel to it.
        let copied = match site.and_then(Site::ssh) {
            Some(ssh) => format!("ssh -N -L {addr}:{addr} {}", ssh.host),
            None => addr.clone(),
        };
        let what = if copied == addr {
            "click to copy"
        } else {
            "click to copy the ssh command that makes it reachable from here"
        };
        let tooltip = format!("Proxy listener{place} ({state_word}) — {what}");
        let a11y = format!("Proxy listener {addr}{place}, {state_word}: {what}.");
        Some(
            Button::new("proxy")
                .xsmall()
                .ghost()
                .rounded_full()
                .px_2()
                .bg(t.secondary)
                .tooltip(tooltip)
                .accessibility_label(a11y)
                .child(dot(color))
                .child(format!("{addr}{place}"))
                .when(!connected, |b| {
                    b.child(div().text_color(t.muted_foreground).child("· offline"))
                })
                .on_click(move |_, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(copied.clone()))
                }),
        )
    }

    /// `Intercept on · N held` while intercept is on.
    fn intercept_pill(&self, cx: &Context<Self>) -> Option<Button> {
        let (on, held) = self.intercept;
        if !on {
            return None;
        }
        let warning = cx.theme().warning;
        let label = if held > 0 {
            format!("Intercept on · {held} held")
        } else {
            "Intercept on".to_owned()
        };
        Some(
            Button::new("intercept-pill")
                .xsmall()
                .ghost()
                .rounded_full()
                .px_2()
                .bg(warning.alpha(0.15))
                .text_color(warning)
                .tooltip("Show Intercept")
                .child(dot(warning))
                .child(label)
                .on_click(cx.listener(|app, _, w, cx| app.show_intercept(w, cx))),
        )
    }

    fn scope_pill(&self, cx: &Context<Self>) -> Option<Button> {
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
                .child(label)
                .on_click(cx.listener(|app, _, w, cx| app.show_scope(w, cx))),
        )
    }

    pub(super) fn progress(&self, done: i64, planned: i64, cx: &App) -> Div {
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

    fn event_log(&self, window: &Window, cx: &Context<Self>) -> Div {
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
        let selected = self.event;
        let table = uniform_list("events", count, move |range, _, cx| {
            let app = owner.read(cx);
            let t = cx.theme();
            range
                .filter_map(|i| {
                    let event = app.connection.events.rows.get(rows[i])?;
                    let color = level_color(event.level, cx);
                    let seq = event.seq;
                    let active = selected == Some(seq);
                    let hover = t.list_hover;
                    let owner = owner.clone();
                    Some(
                        h_flex()
                            .id(("event", seq as usize))
                            .w_full()
                            .h(m.row)
                            .when(i % 2 == 1, |el| el.bg(t.table_even))
                            .when(active, |el| el.bg(t.list_active))
                            .when(!active, |el| el.hover(move |el| el.bg(hover)))
                            .px_3()
                            .gap_3()
                            .typeset(CALLOUT)
                            .child(div().w(px(42.)).child(event.seq.to_string()))
                            .child(
                                div()
                                    .w(px(94.))
                                    .font_family(t.mono_font_family.clone())
                                    .child(events::local_time(event.at, "%H:%M:%S")),
                            )
                            .child(
                                div()
                                    .w(px(62.))
                                    .text_color(color)
                                    .child(format!("{:?}", event.level)),
                            )
                            .child(div().w(px(110.)).truncate().child(event.kind.clone()))
                            .child(div().flex_1().truncate().child(event.message.clone()))
                            .on_click(move |_, _, cx| {
                                owner.update(cx, |app, cx| {
                                    app.event = Some(seq);
                                    cx.notify();
                                })
                            }),
                    )
                })
                .collect()
        })
        .w_full()
        .flex_1()
        .min_h_0();
        let width = window.viewport_size().width - m.gutter * 2.;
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
                    div().flex_1().min_h_0().child(
                        h_resizable("events-split")
                            .child(
                                resizable_panel()
                                    .size(width * 0.45)
                                    .size_range(width * 0.25..width * 0.75)
                                    .child(self.event_list(table, count, cx)),
                            )
                            .child(
                                resizable_panel().child(
                                    div()
                                        .id("event-detail")
                                        .size_full()
                                        .border_l_1()
                                        .border_color(cx.theme().border)
                                        .overflow_y_scroll()
                                        .child(self.event_detail(cx)),
                                ),
                            ),
                    ),
                ),
        )
    }

    /// The Event log's column header and rows (or why there are none).
    fn event_list(&self, table: impl IntoElement, count: usize, cx: &Context<Self>) -> Div {
        let events = &self.connection.events;
        v_flex()
            .size_full()
            .min_h_0()
            .child(
                h_flex()
                    .flex_none()
                    .h(self.metrics.row)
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
            .when(count > 0, |el| el.child(table))
    }

    /// The selected event: time, type, source, the whole message, and its issue.
    fn event_detail(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let Some(e) = self
            .connection
            .events
            .rows
            .iter()
            .find(|e| Some(e.seq) == self.event)
        else {
            return v_flex()
                .p_3()
                .text_color(t.muted_foreground)
                .child("Select an event.");
        };
        let message = e.message.clone();
        v_flex()
            .p_3()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(dot(level_color(e.level, cx)))
                    .child(
                        div()
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Event detail"),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("event-copy")
                            .ghost()
                            .small()
                            .icon(IconName::Copy)
                            .tooltip("Copy message")
                            .accessibility_label("Copy message")
                            .on_click(move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(message.clone()))
                            }),
                    ),
            )
            .child(
                v_flex()
                    .child(self.property_row(
                        0,
                        "Time",
                        events::local_time(e.at, "%H:%M:%S %-d %b %Y"),
                        cx,
                    ))
                    .child(self.property_row(1, "Type", format!("{:?}", e.level), cx))
                    .child(self.property_row(2, "Source", e.kind.clone(), cx)),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(div().font_weight(FontWeight::BOLD).child("Message"))
                    .child(
                        div()
                            .font_family(t.mono_font_family.clone())
                            .text_size(t.mono_font_size)
                            .child(SelectableText::new("event-message", e.message.clone())),
                    ),
            )
            .children(events::issue_ref(&e.message).map(|id| {
                h_flex().child(self.link("event-open-issue", "Open issue", cx).on_click(
                    cx.listener(move |app, _, window, cx| {
                        app.drawer = Some(Drawer::Issues);
                        app.connection.events.set_open(false);
                        app.select_issue(id, window, cx);
                    }),
                ))
            }))
    }

    /// `issue.set` with `fields` on each issue of `ids`, then reloads the selected one.
    pub(super) fn triage(
        &mut self,
        ids: Vec<i64>,
        fields: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(mut api) = self.api.clone() else {
            return;
        };
        let job = self.runtime.spawn(async move {
            for id in ids {
                let mut args = fields.clone();
                args["id"] = json!(id.to_string());
                live::call::<Value>(&mut api, false, "issue.set", args).await?;
            }
            Ok::<(), String>(())
        });
        self.triage_task = Some(cx.spawn_in(window, async move |this, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = this.update_in(cx, |app, window, cx| {
                app.triage_task = None;
                match result {
                    Ok(()) => {
                        if let Some(id) = app.issue {
                            app.load_issue_detail(id, false, window, cx);
                        }
                    }
                    Err(e) => app.connection.events.push(
                        Level::Error,
                        "desktop",
                        format!("Issue triage: {e}"),
                    ),
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// State, severity and confidence dropdowns and the note of the selected issue.
    fn triage_row(&self, slot: usize, detail: &IssueDetail, cx: &Context<Self>) -> Div {
        let id = detail.issue.id;
        let at = |list: &[&str], value: &str| {
            list.iter()
                .position(|v| v.eq_ignore_ascii_case(value))
                .unwrap_or(0)
        };
        let pick = |key: &'static str, list: &'static [&'static str]| {
            move |app: &mut Desktop, i: usize, window: &mut Window, cx: &mut Context<Desktop>| {
                app.triage(vec![id], json!({ key: list[i] }), window, cx)
            }
        };
        v_flex()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .child(widgets::label("State", cx))
                    .child(widgets::choice(
                        ("triage-state", slot),
                        &issue_forms::STATES,
                        at(&issue_forms::STATES, &detail.issue.state),
                        cx,
                        pick("state", &issue_forms::STATES),
                    ))
                    .child(widgets::label("Severity", cx))
                    .child(widgets::choice(
                        ("triage-sev", slot),
                        &issue_forms::SEVERITIES,
                        at(&issue_forms::SEVERITIES, &detail.issue.sev),
                        cx,
                        pick("severity", &issue_forms::SEVERITIES),
                    ))
                    .child(widgets::label("Confidence", cx))
                    .child(widgets::choice(
                        ("triage-conf", slot),
                        &issue_forms::CONFIDENCES,
                        at(&issue_forms::CONFIDENCES, &detail.confidence),
                        cx,
                        pick("confidence", &issue_forms::CONFIDENCES),
                    )),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .child(self.input(&self.triage_note[slot], "Issue note")),
                    )
                    .child(
                        self.button(("triage-note-save", slot), "Save")
                            .ghost()
                            .disabled(self.triage_task.is_some())
                            .on_click(cx.listener(move |app, _, window, cx| {
                                let note = app.triage_note[slot].read(cx).value().to_string();
                                app.triage(vec![id], json!({"note": note}), window, cx)
                            })),
                    ),
            )
    }

    fn issue_detail(&self, slot: usize, cx: &Context<Self>) -> Div {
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
                                SharedString::from(format!("issue-{slot}-{label}")),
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
            .child(self.triage_row(slot, detail, cx))
            .children(section("URL", &detail.url, true))
            .children(section("Confidence", &detail.confidence, false))
            .children(section("Detail", live::unfence(&detail.detail), false))
            .children(section("Evidence", live::unfence(&detail.evidence), true))
            .children(section("Remediation", &detail.remediation, false))
    }

    /// The exchange the selected issue was filed on.
    pub(super) fn issue_exchange(&self) -> Option<String> {
        self.issues
            .iter()
            .find(|i| Some(i.id) == self.issue)
            .map(|i| &i.x)
            .or_else(|| {
                self.issue_detail
                    .as_ref()
                    .filter(|d| Some(d.issue.id) == self.issue)
                    .map(|d| &d.issue.x)
            })
            .filter(|x| !x.is_empty())
            .cloned()
    }

    /// The selected issue: Advisory, and Request / Response when it names an exchange.
    fn issue_pane(&self, place: IssuesPlace, detail_id: &'static str, cx: &Context<Self>) -> Div {
        let tabs: &[IssueTab] = if self.issue_exchange().is_some() {
            &[IssueTab::Advisory, IssueTab::Request, IssueTab::Response]
        } else {
            &[IssueTab::Advisory]
        };
        let labels: Vec<SharedString> = ["Advisory", "Request", "Response"][..tabs.len()]
            .iter()
            .map(|&l| SharedString::from(l))
            .collect();
        let current = if tabs.contains(&self.issue_tab) {
            self.issue_tab
        } else {
            IssueTab::Advisory
        };
        let selected = tabs.iter().position(|&tab| tab == current).unwrap_or(0);
        let tabs = tabs.to_vec();
        // One editor state must not be drawn twice in a frame.
        let slot = usize::from(place == IssuesPlace::Drawer);
        let messages = &self.issue_messages[slot];
        let body = match current {
            IssueTab::Advisory => div()
                .id(detail_id)
                .size_full()
                .overflow_y_scroll()
                .child(self.issue_detail(slot, cx))
                .into_any_element(),
            IssueTab::Request => messages.0.clone().into_any_element(),
            IssueTab::Response => messages.1.clone().into_any_element(),
        };
        v_flex()
            .size_full()
            .child(div().flex_none().px_3().py_1().child(widgets::tabs(
                ("issue-tab", slot),
                &labels,
                selected,
                true,
                cx,
                move |app: &mut Desktop, i, _, cx| {
                    app.issue_tab = tabs[i];
                    cx.notify();
                },
            )))
            .child(div().flex_1().min_h_0().child(body))
    }

    /// All issues: closable in the drawer; in the Dashboard, passive findings only.
    pub(super) fn issues_panel(
        &self,
        place: IssuesPlace,
        window: &Window,
        cx: &Context<Self>,
    ) -> Div {
        let m = self.metrics;
        let t = cx.theme();
        let closable = place == IssuesPlace::Drawer;
        let slot = usize::from(place == IssuesPlace::Drawer);
        let (sev_id, row_id) = if slot == 1 {
            ("severity-drawer", "issue-drawer")
        } else {
            ("severity-main", "issue-main")
        };
        let (split_id, detail_id) = match place {
            IssuesPlace::Drawer => ("issues-split", "issue-detail"),
            IssuesPlace::Target => ("target-issues-split", "target-issue-detail"),
            IssuesPlace::Dashboard => ("dash-issues-split", "dash-issue-detail"),
            IssuesPlace::Job(_) => ("job-issues-split", "job-issue-detail"),
        };
        let mut rows = live::filter_issues(
            &self.issues,
            self.severity,
            &self.issue_filter[slot].read(cx).value(),
            match place {
                IssuesPlace::Dashboard => Some("passive"),
                IssuesPlace::Job(_) => Some("active"),
                _ => None,
            },
            self.issue_state,
        );
        if let IssuesPlace::Job(_) = place {
            let ids = self.audit_issue_ids();
            rows.retain(|&i| ids.contains(&self.issues[i].id));
        }
        let count = rows.len();
        let owner = cx.entity();
        let selected = self.issue;
        let pills = SEVERITIES.iter().enumerate().map(|(i, &(label, sev))| {
            self.button((sev_id, i), label)
                .ghost()
                .selected(self.severity == sev)
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.severity = sev;
                    cx.notify();
                }))
        });
        let table = uniform_list(("issues", slot), count, move |range, _, cx| {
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
                            .id((row_id, i))
                            .w_full()
                            .h(m.row)
                            .when(i % 2 == 1, |el| el.bg(t.table_even))
                            .when(active, |el| el.bg(t.list_active))
                            .when(!active, |el| el.hover(move |el| el.bg(hover)))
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
                            .when(app.issue_marked.contains(&id), |el| {
                                el.border_l_2().border_color(t.primary)
                            })
                            .on_click({
                                let owner = owner.clone();
                                move |e, window, cx| {
                                    if e.modifiers().secondary(cx) {
                                        owner.update(cx, |app, cx| {
                                            if !app.issue_marked.remove(&id) {
                                                app.issue_marked.insert(id);
                                            }
                                            cx.notify();
                                        });
                                        return;
                                    }
                                    owner.update(cx, |app, cx| {
                                        app.issue_marked.clear();
                                        app.select_issue(id, window, cx)
                                    })
                                }
                            })
                            .context_menu(move |menu, window, cx| {
                                let ids: Vec<i64> = {
                                    let app = owner.read(cx);
                                    if app.issue_marked.contains(&id) {
                                        app.issue_marked.iter().copied().collect()
                                    } else {
                                        vec![id]
                                    }
                                };
                                let owner = owner.clone();
                                let states = PopupMenu::build(window, cx, move |mut sub, _, _| {
                                    for state in issue_forms::STATES {
                                        let (owner, ids) = (owner.clone(), ids.clone());
                                        sub = sub.item(PopupMenuItem::new(state).on_click(
                                            move |_, window, cx| {
                                                owner.update(cx, |app, cx| {
                                                    app.triage(
                                                        ids.clone(),
                                                        json!({"state": state}),
                                                        window,
                                                        cx,
                                                    )
                                                })
                                            },
                                        ));
                                    }
                                    sub
                                });
                                menu.item(PopupMenuItem::submenu("Set state", states))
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
        let pane = self.issue_pane(place, detail_id, cx);
        let split = if matches!(place, IssuesPlace::Dashboard | IssuesPlace::Job(_)) {
            let h = window.viewport_size().height;
            v_resizable(split_id)
                .child(
                    resizable_panel()
                        .size(h * 0.4)
                        .size_range(h * 0.15..h * 0.7)
                        .child(list),
                )
                .child(
                    resizable_panel().child(
                        div()
                            .size_full()
                            .border_t_1()
                            .border_color(t.border)
                            .child(pane),
                    ),
                )
        } else {
            let width = window.viewport_size().width - m.gutter * 2.;
            h_resizable(split_id)
                .child(
                    resizable_panel()
                        .size(width * 0.55)
                        .size_range(width * 0.3..width * 0.75)
                        .child(list),
                )
                .child(
                    resizable_panel().child(
                        div()
                            .size_full()
                            .border_l_1()
                            .border_color(t.border)
                            .child(pane),
                    ),
                )
        };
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
                    .child({
                        let at = self
                            .issue_state
                            .and_then(|s| ISSUE_STATE_FILTER.iter().position(|l| *l == s))
                            .unwrap_or(0);
                        widgets::choice(
                            ("issue-state-filter", slot),
                            &ISSUE_STATE_FILTER,
                            at,
                            cx,
                            |app: &mut Desktop, i, _, cx| {
                                app.issue_state = (i > 0).then(|| ISSUE_STATE_FILTER[i]);
                                cx.notify();
                            },
                        )
                    })
                    .child(
                        div().flex_1().min_w_0().child(
                            self.input(&self.issue_filter[slot], "Search issues")
                                .cleanable(true),
                        ),
                    )
                    .child(
                        self.button(("issues-new", slot), "New issue…")
                            .ghost()
                            .on_click(cx.listener(|app, _, w, cx| app.open_new_issue(None, w, cx))),
                    )
                    .child(
                        self.button(("issues-report", slot), "Export report…")
                            .ghost()
                            .on_click(
                                cx.listener(|app, _, w, cx| app.show(Overlay::Report, w, cx)),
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
            .child(div().flex_1().min_h_0().child(split))
    }

    fn status(&self, cx: &Context<Self>) -> Div {
        let events = &self.connection.events;
        let t = cx.theme();
        let (label, color) = self.state(cx);
        let m = self.metrics;
        let warning = self.settings.theme_error.as_deref().or_else(|| {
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
                    .tooltip(by_os!(
                        "Toggle Event log  ⌘⇧E",
                        "Toggle Event log  Ctrl+Shift+E"
                    ))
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
                    .tooltip(by_os!(
                        "Toggle All issues  ⌘⇧I",
                        "Toggle All issues  Ctrl+Shift+I"
                    ))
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
            .when_some(self.har_import_active.as_ref(), |el, active| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_1()
                        .child(meta(cx).child(format!("Importing {}…", active.name)))
                        .child(
                            Button::new("cancel-traffic-import")
                                .xsmall()
                                .ghost()
                                .label("Cancel")
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.cancel_import_traffic(cx);
                                })),
                        ),
                )
            })
            .when_some(self.import_spec.active_name.as_ref(), |el, name| {
                el.child(
                    h_flex()
                        .flex_none()
                        .gap_1()
                        .child(meta(cx).child(format!("Importing {name}…")))
                        .child(
                            Button::new("cancel-spec-import")
                                .xsmall()
                                .ghost()
                                .label("Cancel")
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.cancel_import_spec(cx);
                                })),
                        ),
                )
            })
            .children(self.connection.project.as_ref().map(|site| {
                Button::new("project")
                    .xsmall()
                    .ghost()
                    .icon(if site.host().is_some() {
                        IconName::Globe
                    } else {
                        IconName::Folder
                    })
                    .label(site.title())
                    .tooltip(site.place())
                    .on_click(dispatch(SwitchProject))
            }))
            .child({
                let (on, held) = self.intercept;
                let (label, color) = if on {
                    (format!("Intercept: On · {held} held"), t.warning)
                } else {
                    ("Intercept: Off".to_owned(), t.muted_foreground)
                };
                Button::new("intercept-status")
                    .xsmall()
                    .ghost()
                    .text_color(color)
                    .child(label)
                    .tooltip("Show Intercept")
                    .on_click(cx.listener(|app, _, w, cx| app.show_intercept(w, cx)))
            })
            .child({
                let unseen = self.oast_unseen;
                let (fg, bg) = if unseen > 0 {
                    (t.primary_foreground, t.primary)
                } else {
                    (t.muted_foreground, t.muted)
                };
                Button::new("oast-status")
                    .xsmall()
                    .ghost()
                    .when(unseen > 0, |b| b.text_color(t.primary))
                    .child("OAST")
                    .child(count_badge(unseen, fg, bg))
                    .tooltip("OAST interactions since Collaborator was last opened")
                    .on_click(
                        cx.listener(|app, _, w, cx| app.select_tool(Tool::Collaborator, w, cx)),
                    )
            })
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

    /// Target: Site map, Scope, Issues and Issue definitions sub-tabs.
    fn target(&self, window: &Window, cx: &Context<Self>) -> Div {
        let m = self.metrics;
        const TABS: [TargetTab; 4] = [
            TargetTab::SiteMap,
            TargetTab::Scope,
            TargetTab::Issues,
            TargetTab::IssueDefs,
        ];
        let labels: Vec<SharedString> = ["Site map", "Scope", "Issues", "Issue definitions"]
            .map(SharedString::from)
            .into();
        let selected = TABS.iter().position(|&x| x == self.target_tab).unwrap_or(0);
        let body = match self.target_tab {
            TargetTab::SiteMap => self.views.sitemap.clone().into_any_element(),
            TargetTab::Scope => self.scope_panel(cx).into_any_element(),
            TargetTab::Issues => self
                .issues_panel(IssuesPlace::Target, window, cx)
                .into_any_element(),
            TargetTab::IssueDefs => self.views.issue_defs.clone().into_any_element(),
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
                    .child(widgets::help_text(
                        "enforce-scope-help",
                        "Enforce scope",
                        "Enforced scope blocks agent sends to out-of-scope targets.",
                    ))
                    .child(div().flex_1()),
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
            .child(self.scope_tools(cx))
    }

    /// Test URL: `scope.check`, showing the verdict and the rule that decided it.
    pub(super) fn test_scope(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url = self.scope_test.read(cx).value().trim().to_owned();
        if url.is_empty() {
            return;
        }
        self.scope_test_task = Some(shared::request(
            window,
            cx,
            false,
            "scope.check",
            json!({"url": url}),
            |app: &mut Self, result: Result<Value, String>, _, cx| {
                app.scope_test_task = None;
                app.scope_verdict = Some(match result {
                    Ok(v) => scope_verdict(&v),
                    Err(e) => (false, e),
                });
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// The recent scope edits (`scope.audit`).
    pub(super) fn load_scope_audit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.scope_audit_task = Some(shared::request(
            window,
            cx,
            false,
            "scope.audit",
            json!({"limit": 100}),
            |app: &mut Self, result: Result<shared::Items<Value>, String>, _, cx| {
                app.scope_audit_task = None;
                if let Ok(items) = result {
                    app.scope_audit = items.items;
                }
                cx.notify();
            },
        ));
    }

    fn scope_tools(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        v_flex()
            .flex_none()
            .px_3()
            .pb_3()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::label("Test URL", cx))
                    .child(
                        div()
                            .flex_1()
                            .child(self.input(&self.scope_test, "Test URL")),
                    )
                    .child(
                        self.button("scope-test", "Test")
                            .ghost()
                            .disabled(self.scope_test_task.is_some() || self.api.is_none())
                            .on_click(cx.listener(|app, _, w, cx| app.test_scope(w, cx))),
                    )
                    .when_some(self.scope_verdict.clone(), |el, (inside, why)| {
                        el.child(
                            div()
                                .text_color(if inside { t.success } else { t.warning })
                                .child(why),
                        )
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::heading("Recent changes", cx))
                    .child(
                        self.button("scope-audit-refresh", "Refresh")
                            .ghost()
                            .on_click(cx.listener(|app, _, w, cx| app.load_scope_audit(w, cx))),
                    ),
            )
            .child(
                v_flex()
                    .id("scope-audit")
                    .max_h(px(160.))
                    .overflow_y_scroll()
                    .when(self.scope_audit.is_empty(), |el| {
                        el.child(
                            div()
                                .text_color(t.muted_foreground)
                                .child("No scope edits yet"),
                        )
                    })
                    .children(self.scope_audit.iter().map(|row| {
                        h_flex()
                            .h(m.row)
                            .gap_3()
                            .child(div().w(px(150.)).child(events::local_time(
                                row["t"].as_i64().unwrap_or(0),
                                "%H:%M:%S %-d %b %Y",
                            )))
                            .child(
                                div()
                                    .w(px(90.))
                                    .child(row["action"].as_str().unwrap_or_default().to_owned()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family(t.mono_font_family.clone())
                                    .child(row["rule"].as_str().unwrap_or_default().to_owned()),
                            )
                            .child(widgets::label(
                                row["session"].as_str().unwrap_or_default().to_owned(),
                                cx,
                            ))
                    })),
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
                None => self.dashboard(window, cx).into_any_element(),
            };
            let content = if let Some(drawer) = self.drawer {
                let drawer = match drawer {
                    Drawer::Events => self.event_log(window, cx),
                    Drawer::Issues => v_flex().size_full().pt(m.gutter).child(self.issues_panel(
                        IssuesPlace::Drawer,
                        window,
                        cx,
                    )),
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
            // A hidden tab shows while it is the selected tool.
            let mut strip = self.store.prefs.visible_tools();
            if !strip.contains(&tool) {
                strip.push(tool);
            }
            let labels: Vec<SharedString> = strip
                .iter()
                .map(|tool| SharedString::from(tool.label()))
                .collect();
            let selected = strip.iter().position(|&x| x == tool).unwrap_or(0);
            let (strip_click, strip_menu) = (strip.clone(), strip.clone());
            el = el
                .child(
                    h_flex()
                        .id("tool-strip")
                        .h(m.tab)
                        .px(m.gutter)
                        .flex_none()
                        .bg(m.frame)
                        .overflow_x_scroll()
                        .child({
                            let owner = cx.weak_entity();
                            widgets::tabs_with_menu(
                                "tool",
                                &labels,
                                selected,
                                false,
                                cx,
                                move |app: &mut Self, i, window, cx| {
                                    if let Some(&tool) = strip_click.get(i) {
                                        app.select_tool(tool, window, cx)
                                    }
                                },
                                move |i, menu, _, _| {
                                    let Some(&tool) = strip_menu.get(i) else {
                                        return menu;
                                    };
                                    let tab = |label: &'static str, f: fn(&mut Desktop, Tool)| {
                                        let owner = owner.clone();
                                        PopupMenuItem::new(label).on_click(move |_, _, cx| {
                                            let _ = owner.update(cx, |app, cx| {
                                                f(app, tool);
                                                app.rebind(cx);
                                            });
                                        })
                                    };
                                    let owner_detach = owner.clone();
                                    menu.item(
                                        PopupMenuItem::new("Open in new window")
                                            .disabled(!tools::DETACHABLE.contains(&tool))
                                            .on_click(move |_, window, cx| {
                                                let _ = owner_detach.update(cx, |app, cx| {
                                                    app.detach(tool, None, window, cx)
                                                });
                                            }),
                                    )
                                    .separator()
                                    .item(tab("Move left", |app, t| {
                                        app.store.prefs.move_tool(t, -1)
                                    }))
                                    .item(tab("Move right", |app, t| {
                                        app.store.prefs.move_tool(t, 1)
                                    }))
                                    .item(tab("Pin to front", |app, t| {
                                        app.store.prefs.move_tool(t, isize::MIN)
                                    }))
                                    .item(tab("Hide tab", |app, t| {
                                        if !app.store.prefs.hidden_tools.contains(&t) {
                                            app.store.prefs.hidden_tools.push(t);
                                        }
                                    }))
                                    .item(tab("Show all tabs", |app, _| {
                                        app.store.prefs.hidden_tools.clear()
                                    }))
                                },
                            )
                        }),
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
    fn scope_verdicts_name_the_deciding_rule() {
        use serde_json::json;
        let v = |j| super::scope_verdict(&j);
        assert_eq!(
            v(json!({"in_scope": true, "include": "*.a.test", "exclude": null, "unset": false})),
            (true, "In scope: included by *.a.test".to_owned())
        );
        assert_eq!(
            v(json!({"in_scope": false, "include": "*.a.test", "exclude": "https://a.test/logout"})).1,
            "Out of scope: excluded by https://a.test/logout"
        );
        assert_eq!(
            v(json!({"in_scope": false, "unset": true})),
            (
                true,
                "Scope unset: views show all traffic (enforced egress needs an include rule)"
                    .to_owned()
            )
        );
        assert_eq!(
            v(json!({"in_scope": false})).1,
            "Out of scope: no include rule matches"
        );
    }

    #[test]
    fn future_start_clamps_to_zero() {
        assert_eq!(super::duration(-1), "00:00:00");
        assert_eq!(super::duration(90061), "25:01:01");
    }
}

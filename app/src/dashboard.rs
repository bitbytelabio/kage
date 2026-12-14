//! The Dashboard: a column of task cards (the two live proxy tasks, then the daemon's jobs)
//! and the selected task's workspace (Summary, Issues, Task log), after Burp Suite's.

use super::*;
use events::Events;
use gpui::{
    base::SelectableText,
    component::{h_resizable, resizable_panel},
};
use kage_query::url::{host_of, path_query};
use live::{Issue, Job};
use shell::{
    IssuesPlace, count_badge, dot, duration, island_frame, meta, severity_color, severity_rank,
    state_color,
};

/// A Dashboard task: one of the two always-on proxy tasks, or a daemon job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum TaskRef {
    #[default]
    LiveAudit,
    LiveCapture,
    Job(i64),
}

impl TaskRef {
    pub(super) fn job(self) -> Option<i64> {
        match self {
            TaskRef::Job(id) => Some(id),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DashTab {
    #[default]
    Summary,
    Issues,
    Log,
}

const JOB_STATES: [&str; 5] = ["All", "Running", "Paused", "Finished", "Failed"];
/// Event kinds shown in the Live capture log.
const CAPTURE_KINDS: [&str; 5] = ["held", "scope-hidden", "scope-out", "tap", "net-warning"];
/// Task log rows kept on screen.
const LOG_ROWS: usize = 500;
/// Recent requests on the Live capture summary.
const RECENT_ROWS: usize = 100;

/// Whether `message` names job `id` (`kage://job/12`, not `kage://job/123`).
pub(super) fn mentions_job(message: &str, id: i64) -> bool {
    let needle = format!("kage://job/{id}");
    message.match_indices(&needle).any(|(at, _)| {
        !message[at + needle.len()..]
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit())
    })
}

/// [critical + high, medium, low, other].
pub(super) fn severity_counts<'a>(issues: impl Iterator<Item = &'a Issue>) -> [usize; 4] {
    let mut counts = [0; 4];
    for issue in issues {
        counts[match severity_rank(&issue.sev) {
            3 => 0,
            2 => 1,
            1 => 2,
            _ => 3,
        }] += 1;
    }
    counts
}

/// Indexes of the issues from `source` (all when `None`): most severe, then newest first.
pub(super) fn serious_order(issues: &[Issue], source: Option<&str>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..issues.len())
        .filter(|&i| source.is_none_or(|s| issues[i].source == s))
        .collect();
    order.sort_by(|&a, &b| {
        let (a, b) = (&issues[a], &issues[b]);
        severity_rank(&b.sev)
            .cmp(&severity_rank(&a.sev))
            .then(b.ts.cmp(&a.ts))
            .then(b.id.cmp(&a.id))
    });
    order
}

/// Indexes into `events.rows` of the task's lines, oldest first.
pub(super) fn task_log(events: &Events, task: TaskRef) -> Vec<usize> {
    events
        .rows
        .iter()
        .enumerate()
        .filter(|(_, e)| match task {
            TaskRef::LiveAudit => e.kind == "issue" && e.message.contains("source=passive"),
            TaskRef::LiveCapture => CAPTURE_KINDS.contains(&e.kind.as_str()),
            TaskRef::Job(id) => mentions_job(&e.message, id),
        })
        .map(|(i, _)| i)
        .collect()
}

/// Whether `job` passes the state filter (an index into [`JOB_STATES`]) and the search.
pub(super) fn job_matches(job: &Job, state: usize, search: &str) -> bool {
    let state_ok = match state {
        0 => true,
        1 => job.state == "running",
        2 => job.state == "paused",
        3 => job.state == "done",
        _ => !matches!(job.state.as_str(), "running" | "paused" | "done"),
    };
    let needle = search.trim().to_lowercase();
    state_ok
        && (needle.is_empty()
            || job.label.to_lowercase().contains(&needle)
            || job.kind.to_lowercase().contains(&needle)
            || format!("#{}", job.id).contains(&needle))
}

/// The live tasks' settings, from `config.show`.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct LiveCfg {
    passive: bool,
    /// `all` or `in`.
    passive_scope: String,
    strength: String,
    threshold: String,
    capture: bool,
}

impl LiveCfg {
    fn from_show(v: &Value) -> Self {
        let e = &v["effective"];
        let text = |v: &Value, d: &str| v.as_str().unwrap_or(d).to_owned();
        Self {
            passive: e["scan"]["passive"].as_bool().unwrap_or(true),
            passive_scope: text(&e["scan"]["passive_scope"], "all"),
            strength: text(&e["scan"]["strength"], "medium"),
            threshold: text(&e["scan"]["threshold"], "tentative"),
            capture: e["proxy"]["capture"].as_bool().unwrap_or(true),
        }
    }

    /// Whether the live task is running.
    fn on(&self, task: TaskRef) -> bool {
        match task {
            TaskRef::LiveAudit => self.passive,
            TaskRef::LiveCapture => self.capture,
            TaskRef::Job(_) => true,
        }
    }
}

const PASSIVE_SCOPES: [&str; 2] = ["All traffic", "In-scope only"];
const STRENGTHS: [&str; 3] = ["low", "medium", "high"];
const THRESHOLDS: [&str; 3] = ["tentative", "firm", "certain"];

fn job_title(job: &Job) -> &str {
    if job.label.is_empty() {
        &job.kind
    } else {
        &job.label
    }
}

/// The Live audit task title reflecting whether passive scanning is limited to in-scope traffic.
fn live_audit_title(live_cfg: Option<&LiveCfg>) -> &'static str {
    if live_cfg.is_some_and(|c| c.passive_scope == "in") {
        "Live audit from Proxy (in scope)"
    } else {
        "Live audit from Proxy (all traffic)"
    }
}

/// Whether the Dashboard workspace shows a Restart button for a job in `state`.
fn can_restart_job(state: &str) -> bool {
    matches!(
        state,
        "done" | "partial" | "failed" | "cancelled" | "interrupted"
    )
}

impl Desktop {
    pub(super) fn dashboard(&self, window: &Window, cx: &Context<Self>) -> Div {
        let m = self.metrics;
        div().size_full().child(
            h_resizable("dashboard")
                .child(
                    resizable_panel()
                        .size(px(280.))
                        .size_range(px(220.)..px(400.))
                        .child(div().size_full().pr(m.gutter).child(self.task_column(cx))),
                )
                .child(resizable_panel().child(self.task_workspace(window, cx))),
        )
    }

    /// A task card; `task` is selected on click.
    fn card(&self, id: impl Into<ElementId>, task: TaskRef, cx: &Context<Self>) -> Stateful<Div> {
        let t = cx.theme();
        let m = self.metrics;
        let hover = t.list_hover;
        v_flex()
            .id(id)
            .flex_none()
            .p_2()
            .gap_1()
            .rounded(px(6.))
            .border_1()
            .map(|d| {
                if self.task == task {
                    d.bg(m.tab_active).border_color(m.tab_active_border)
                } else {
                    d.bg(t.secondary)
                        .border_color(t.border)
                        .hover(move |s| s.bg(hover))
                }
            })
            .on_click(cx.listener(move |app, _, _, cx| app.select_task(task, cx)))
    }

    fn card_title(title: String) -> Div {
        div()
            .min_w_0()
            .truncate()
            .font_weight(FontWeight::SEMIBOLD)
            .child(title)
    }

    fn listener_addr(&self) -> Option<String> {
        self.connection
            .info
            .as_ref()
            .map(|i| i.proxy_addr.trim_start_matches("http://").to_owned())
            .filter(|a| !a.is_empty())
    }

    fn task_column(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let passive = || self.issues.iter().filter(|i| i.source == "passive");
        let counts = severity_counts(passive());
        let colors = [
            severity_color("high", cx),
            severity_color("medium", cx),
            severity_color("low", cx),
            t.muted_foreground,
        ];
        let badges = counts.iter().zip(colors).map(|(&n, color)| {
            if n == 0 {
                count_badge(n, t.muted_foreground, t.secondary_active)
            } else {
                count_badge(n, color, color.alpha(0.15))
            }
        });
        let traffic = self.traffic.read(cx);
        let search = self.task_filter.read(cx).value();
        let jobs: Vec<&Job> = self
            .jobs
            .iter()
            .filter(|j| job_matches(j, self.task_state, &search))
            .collect();
        let empty = if self.api.is_none() && self.jobs.is_empty() {
            Some("Waiting for kaged…")
        } else if jobs.is_empty() {
            Some("No tasks yet. Tasks started from the kage CLI or agents appear here.")
        } else {
            None
        };
        let job_cards = jobs.into_iter().map(|job| {
            let color = state_color(&job.state, cx);
            self.card(("task", job.id as usize), TaskRef::Job(job.id), cx)
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Self::card_title(format!("#{}. {}", job.id, job_title(job))).flex_1(),
                        )
                        .child(dot(color))
                        .child(meta(cx).child(job.state.clone())),
                )
                .child(meta(cx).child(job.kind.clone()))
                .when(job.planned > 0, |el| {
                    let pct = job.done * 100 / job.planned.max(1);
                    el.child(self.progress(job.done, job.planned, cx))
                        .child(meta(cx).child(format!("{pct}% · {}/{}", job.done, job.planned)))
                })
        });
        island_frame(m, cx)
            .child(
                h_flex()
                    .flex_none()
                    .h(m.control + px(14.))
                    .px_3()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Tasks"),
                    )
                    .child(
                        self.button("new-scan", "New scan…")
                            .ghost()
                            .tooltip("Start an active scan")
                            .on_click(cx.listener(|app, _, w, cx| {
                                app.open_scan(super::scan_launch::ScanTarget::default(), w, cx)
                            })),
                    )
                    .child(
                        self.button("refresh-live", "Refresh")
                            .ghost()
                            .icon(IconName::RefreshCw)
                            .tooltip("Reload tasks, issues and scope")
                            .on_click(dispatch(RefreshLive)),
                    ),
            )
            .child(
                h_flex()
                    .flex_none()
                    .px_3()
                    .pb_2()
                    .gap_2()
                    .child(widgets::choice(
                        "task-state",
                        &JOB_STATES,
                        self.task_state,
                        cx,
                        |app: &mut Self, i, _, cx| {
                            app.task_state = i;
                            cx.notify();
                        },
                    ))
                    .child(
                        div().flex_1().min_w_0().child(
                            self.input(&self.task_filter, "Search tasks")
                                .cleanable(true),
                        ),
                    ),
            )
            .child(
                v_flex()
                    .id("tasks-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px_2()
                    .pb_2()
                    .gap(px(6.))
                    .child(
                        self.card("task-live-audit", TaskRef::LiveAudit, cx)
                            .child(Self::card_title(format!(
                                "1. {}",
                                live_audit_title(self.live_cfg.as_ref())
                            )))
                            .child(meta(cx).child(
                                if self.live_cfg.as_ref().is_some_and(|c| !c.passive) {
                                    "Passive scan checks · Paused"
                                } else {
                                    "Passive scan checks"
                                },
                            ))
                            .child(
                                h_flex()
                                    .gap_1()
                                    .child(meta(cx).mr_1().child("Issues:"))
                                    .children(badges),
                            ),
                    )
                    .child(
                        self.card("task-live-capture", TaskRef::LiveCapture, cx)
                            .child(Self::card_title("2. Live capture from Proxy".into()))
                            .child(
                                meta(cx).child(
                                    self.listener_addr()
                                        .unwrap_or_else(|| "Not listening".into()),
                                ),
                            )
                            .child(meta(cx).child(format!(
                                "{} requests · {} hosts{}",
                                traffic.rows.len(),
                                traffic.host_count(),
                                if self.live_cfg.as_ref().is_some_and(|c| !c.capture) {
                                    " · Paused"
                                } else {
                                    ""
                                }
                            ))),
                    )
                    .children(job_cards)
                    .when_some(empty, |el, text| {
                        el.child(div().p_2().text_color(t.muted_foreground).child(text))
                    }),
            )
    }

    /// The selected job: from the live list, else from its loaded detail.
    fn selected_job(&self) -> Option<Job> {
        let id = self.task.job()?;
        self.jobs.iter().find(|j| j.id == id).cloned().or_else(|| {
            self.task_detail
                .as_ref()
                .and_then(|d| serde_json::from_value(d.clone()).ok())
        })
    }

    /// Reads the live tasks' settings (`config.show`).
    pub(super) fn load_live_cfg(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.cfg_task = Some(shared::request(
            window,
            cx,
            false,
            "config.show",
            json!({}),
            |app: &mut Self, result: Result<Value, String>, _, cx| {
                app.cfg_task = None;
                match result {
                    Ok(v) => app.live_cfg = Some(LiveCfg::from_show(&v)),
                    Err(e) => app.connection.events.push(
                        Level::Error,
                        "connection",
                        format!("config.show: {e}"),
                    ),
                }
                cx.notify();
            },
        ));
    }

    /// Sets one live-task setting, then reads them all again.
    fn set_live_cfg(
        &mut self,
        key: &'static str,
        value: String,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.cfg_task = Some(shared::request(
            window,
            cx,
            true,
            "config.set",
            json!({"key": key, "value": value}),
            move |app: &mut Self, result: Result<Value, String>, window, cx| {
                app.cfg_task = None;
                if let Err(e) = result {
                    app.connection.events.push(
                        Level::Error,
                        "connection",
                        format!("config.set {key}: {e}"),
                    );
                }
                app.load_live_cfg(window, cx);
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn job_op(&mut self, f: &'static str, id: i64, window: &Window, cx: &mut Context<Self>) {
        self.job_op = Some(shared::request(
            window,
            cx,
            true,
            f,
            json!({"job": id.to_string()}),
            move |app: &mut Self, result: Result<Value, String>, _, cx| {
                app.job_op = None;
                if let Err(e) = result {
                    app.connection.events.push(
                        Level::Error,
                        "connection",
                        format!("{f} #{id}: {e}"),
                    );
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn task_workspace(&self, window: &Window, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let job = self.selected_job();
        let title = match self.task {
            TaskRef::LiveAudit => live_audit_title(self.live_cfg.as_ref()).to_owned(),
            TaskRef::LiveCapture => "Live capture from Proxy".to_owned(),
            TaskRef::Job(id) => {
                format!("#{id}. {}", job.as_ref().map(job_title).unwrap_or_default())
            }
        };
        let pill = match &job {
            Some(job) => {
                let color = state_color(&job.state, cx);
                h_flex()
                    .flex_none()
                    .gap_1()
                    .px_2()
                    .rounded_full()
                    .bg(color.alpha(0.13))
                    .child(dot(color))
                    .child(meta(cx).child(job.state.clone()))
            }
            None => {
                let on = self.live_cfg.as_ref().is_none_or(|c| c.on(self.task));
                let (color, label) = if on {
                    (t.success, "Live")
                } else {
                    (t.warning, "Paused")
                };
                h_flex()
                    .flex_none()
                    .gap_1()
                    .px_2()
                    .rounded_full()
                    .bg(color.alpha(0.13))
                    .child(dot(color))
                    .child(meta(cx).text_color(color).child(label))
            }
        };
        let busy = self.job_op.is_some();
        let job_button = |label: &'static str, f: &'static str, id: i64| {
            self.button(label, label)
                .ghost()
                .small()
                .disabled(busy)
                .on_click(cx.listener(move |app, _, w, cx| app.job_op(f, id, w, cx)))
        };
        let buttons: Vec<Button> = match &job {
            Some(job) => {
                let id = job.id;
                match job.state.as_str() {
                    "running" => vec![
                        job_button("Pause", "job.pause", id),
                        job_button("Cancel", "job.cancel", id),
                    ],
                    "paused" => vec![
                        job_button("Resume", "job.resume", id),
                        job_button("Cancel", "job.cancel", id),
                    ],
                    s if can_restart_job(s) => {
                        vec![job_button("Restart", "job.restart", id)]
                    }
                    _ => Vec::new(),
                }
            }
            None => match (&self.live_cfg, self.task) {
                (Some(c), task @ (TaskRef::LiveAudit | TaskRef::LiveCapture)) => {
                    let key = if task == TaskRef::LiveAudit {
                        "scan.passive"
                    } else {
                        "proxy.capture"
                    };
                    let on = c.on(task);
                    vec![
                        self.button("live-toggle", if on { "Pause" } else { "Resume" })
                            .ghost()
                            .small()
                            .loading(self.cfg_task.is_some())
                            .disabled(self.cfg_task.is_some())
                            .on_click(cx.listener(move |app, _, w, cx| {
                                app.set_live_cfg(key, (!on).to_string(), w, cx)
                            })),
                    ]
                }
                _ => Vec::new(),
            },
        };
        let tabs: &[DashTab] = if self.task == TaskRef::LiveAudit {
            &[DashTab::Summary, DashTab::Issues, DashTab::Log]
        } else {
            &[DashTab::Summary, DashTab::Log]
        };
        let labels: Vec<SharedString> = tabs
            .iter()
            .map(|tab| {
                SharedString::from(match tab {
                    DashTab::Summary => "Summary",
                    DashTab::Issues => "Issues",
                    DashTab::Log => "Task log",
                })
            })
            .collect();
        let tab = if tabs.contains(&self.dash_tab) {
            self.dash_tab
        } else {
            DashTab::Summary
        };
        let selected = tabs.iter().position(|&x| x == tab).unwrap_or(0);
        let body = match tab {
            DashTab::Summary => self.summary(job.as_ref(), cx).into_any_element(),
            DashTab::Issues => self
                .issues_panel(IssuesPlace::Dashboard, window, cx)
                .into_any_element(),
            DashTab::Log => div()
                .size_full()
                .p(m.gutter)
                .child(self.log_list(true, cx))
                .into_any_element(),
        };
        island_frame(m, cx)
            .child(
                h_flex()
                    .flex_none()
                    .h(m.control + px(14.))
                    .px_3()
                    .gap_2()
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(pill)
                    .child(div().flex_1())
                    .children(buttons)
                    .child(
                        self.button("daemon-details", "Daemon details")
                            .on_click(dispatch(Health)),
                    ),
            )
            .child(div().flex_none().px_3().pb_2().child(widgets::tabs(
                "dash-tab",
                &labels,
                selected,
                true,
                cx,
                move |app: &mut Self, i, _, cx| {
                    let tabs: &[DashTab] = if app.task == TaskRef::LiveAudit {
                        &[DashTab::Summary, DashTab::Issues, DashTab::Log]
                    } else {
                        &[DashTab::Summary, DashTab::Log]
                    };
                    app.dash_tab = tabs.get(i).copied().unwrap_or_default();
                    cx.notify();
                },
            )))
            .child(div().flex_1().min_h_0().overflow_hidden().child(body))
    }

    /// A bordered sub-panel of the Summary, with a title and an optional link.
    fn section(&self, title: &'static str, link: Option<Button>, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        v_flex()
            .min_h_0()
            .overflow_hidden()
            .rounded(px(6.))
            .border_1()
            .border_color(t.border)
            .bg(t.secondary)
            .child(
                h_flex()
                    .flex_none()
                    .h(self.metrics.control + px(8.))
                    .px_3()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .typeset(TITLE)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .children(link),
            )
    }

    pub(super) fn link(&self, id: &'static str, label: &'static str, cx: &Context<Self>) -> Button {
        self.button(id, label)
            .ghost()
            .small()
            .text_color(cx.theme().primary)
    }

    fn summary(&self, job: Option<&Job>, cx: &Context<Self>) -> Div {
        let m = self.metrics;
        let left = match self.task {
            TaskRef::LiveAudit => self
                .section(
                    "Most serious vulnerabilities found (live)",
                    Some(
                        self.link("dash-view-all", "View all", cx)
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.dash_tab = DashTab::Issues;
                                cx.notify();
                            })),
                    ),
                    cx,
                )
                .child(self.serious_issues(cx)),
            TaskRef::LiveCapture => self
                .section(
                    "Recent requests",
                    Some(self.link("dash-logger", "Open Logger", cx).on_click(
                        cx.listener(|app, _, w, cx| app.select_tool(Tool::Logger, w, cx)),
                    )),
                    cx,
                )
                .child(self.recent_requests(cx)),
            TaskRef::Job(_) => self
                .section("Result", None, cx)
                .child(self.job_result(job, cx)),
        };
        let scope_link = (self.task.job().is_none()).then(|| {
            self.link("dash-scope", "Scope settings", cx)
                .on_click(cx.listener(|app, _, w, cx| app.show_scope(w, cx)))
        });
        h_flex()
            .size_full()
            .items_stretch()
            .gap(m.gutter)
            .p(m.gutter)
            .child(
                div()
                    .flex_basis(relative(0.55))
                    .flex_grow(1.)
                    .min_w_0()
                    .min_h_0()
                    .child(left.size_full()),
            )
            .child(
                v_flex()
                    .flex_basis(relative(0.45))
                    .flex_grow(1.)
                    .min_w_0()
                    .min_h_0()
                    .gap(m.gutter)
                    .child(
                        self.section("Task configuration", scope_link, cx)
                            .flex_none()
                            .child(self.task_configuration(job, cx)),
                    )
                    .child(
                        self.section("Task progress", None, cx)
                            .flex_none()
                            .child(self.task_progress(job, cx)),
                    )
                    .child(
                        self.section("Task log", None, cx)
                            .flex_1()
                            .min_h(px(120.))
                            .child(self.log_list(false, cx)),
                    ),
            )
    }

    fn scope_line(&self) -> (String, String) {
        match &self.scope {
            Some(s) => (
                if s.enforce { "Enforced" } else { "View only" }.to_owned(),
                format!(
                    "{} include, {} exclude rules",
                    s.include.len(),
                    s.exclude.len()
                ),
            ),
            None => ("—".to_owned(), String::new()),
        }
    }

    fn task_configuration(&self, job: Option<&Job>, cx: &Context<Self>) -> Div {
        let (enforce, rules) = self.scope_line();
        let scope = if rules.is_empty() {
            enforce
        } else {
            format!("{enforce} · {rules}")
        };
        if self.task == TaskRef::LiveAudit
            && let Some(c) = &self.live_cfg
        {
            let scope_ix = usize::from(c.passive_scope == "in");
            let strength_ix = STRENGTHS.iter().position(|s| *s == c.strength).unwrap_or(1);
            let threshold_ix = THRESHOLDS
                .iter()
                .position(|s| *s == c.threshold)
                .unwrap_or(0);
            return v_flex()
                .child(self.property_row(0, "Task type", "Live audit", cx))
                .child(self.property_row(
                    1,
                    "Status",
                    if c.passive {
                        "Running"
                    } else {
                        "Paused (new traffic waits)"
                    },
                    cx,
                ))
                .child(self.property_row(
                    2,
                    "Scope",
                    widgets::choice(
                        "live-scope",
                        &PASSIVE_SCOPES,
                        scope_ix,
                        cx,
                        |app: &mut Self, i, w, cx| {
                            app.set_live_cfg(
                                "scan.passive_scope",
                                if i == 1 { "in" } else { "all" }.into(),
                                w,
                                cx,
                            )
                        },
                    ),
                    cx,
                ))
                .child(self.property_row(
                    3,
                    "Strength",
                    widgets::choice(
                        "live-strength",
                        &STRENGTHS,
                        strength_ix,
                        cx,
                        |app: &mut Self, i, w, cx| {
                            app.set_live_cfg("scan.strength", STRENGTHS[i].into(), w, cx)
                        },
                    ),
                    cx,
                ))
                .child(self.property_row(
                    4,
                    "Threshold",
                    widgets::choice(
                        "live-threshold",
                        &THRESHOLDS,
                        threshold_ix,
                        cx,
                        |app: &mut Self, i, w, cx| {
                            app.set_live_cfg("scan.threshold", THRESHOLDS[i].into(), w, cx)
                        },
                    ),
                    cx,
                ))
                .child(self.property_row(5, "Enforcement", scope, cx))
                .child(
                    h_flex().px(px(8.)).py_1().child(
                        self.link("dash-issue-defs", "Issue definitions…", cx)
                            .on_click(
                                cx.listener(|app, _, w, cx| app.show_issue_definitions(w, cx)),
                            ),
                    ),
                );
        }
        let rows: Vec<(&'static str, String)> = match self.task {
            TaskRef::LiveAudit => vec![
                ("Task type", "Live audit".into()),
                ("Scope", "Proxy (all traffic)".into()),
                ("Configuration", "Passive scan checks".into()),
                ("Enforcement", scope),
            ],
            TaskRef::LiveCapture => {
                let mut rows = vec![
                    ("Task type", "Live capture".into()),
                    (
                        "Listener",
                        self.listener_addr().unwrap_or_else(|| "—".into()),
                    ),
                ];
                if let Some(c) = &self.live_cfg {
                    rows.push((
                        "Recording",
                        if c.capture {
                            "Recording".into()
                        } else {
                            "Paused: traffic still flows through the proxy; nothing is stored"
                                .into()
                        },
                    ));
                }
                rows.push(("Enforcement", scope));
                rows
            }
            TaskRef::Job(_) => {
                let job = job.cloned().unwrap_or_default();
                vec![
                    ("Kind", job.kind.clone()),
                    (
                        "Label",
                        if job.label.is_empty() {
                            "—".into()
                        } else {
                            job.label.clone()
                        },
                    ),
                    (
                        "Created",
                        events::local_time(job.created, "%b %-d, %Y %H:%M:%S"),
                    ),
                    (
                        "Finished",
                        events::local_time(job.finished, "%b %-d, %Y %H:%M:%S"),
                    ),
                ]
            }
        };
        v_flex().children(
            rows.into_iter()
                .enumerate()
                .map(|(i, (label, value))| self.property_row(i, label, value, cx)),
        )
    }

    fn task_progress(&self, job: Option<&Job>, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let cells: Vec<(&'static str, String)> = match self.task {
            TaskRef::LiveAudit => {
                let passive: Vec<&Issue> = self
                    .issues
                    .iter()
                    .filter(|i| i.source == "passive")
                    .collect();
                let [high, medium, low, info] = severity_counts(passive.iter().copied());
                let mut hosts: Vec<&str> = passive.iter().map(|i| i.host.as_str()).collect();
                hosts.sort_unstable();
                hosts.dedup();
                vec![
                    ("Total issues", passive.len().to_string()),
                    ("High/Critical", high.to_string()),
                    ("Medium", medium.to_string()),
                    ("Low", low.to_string()),
                    ("Info", info.to_string()),
                    ("Hosts affected", hosts.len().to_string()),
                ]
            }
            TaskRef::LiveCapture => {
                let traffic = self.traffic.read(cx);
                vec![
                    ("Requests", traffic.rows.len().to_string()),
                    ("Hosts", traffic.host_count().to_string()),
                    (
                        "No response",
                        traffic.rows.iter().filter(|r| r.s == 0).count().to_string(),
                    ),
                    (
                        "Last request",
                        traffic
                            .rows
                            .last()
                            .map_or_else(|| "—".into(), |r| events::local_time(r.t, "%H:%M:%S")),
                    ),
                ]
            }
            TaskRef::Job(_) => {
                let job = job.cloned().unwrap_or_default();
                let count = |key: &str| {
                    self.task_detail
                        .as_ref()
                        .and_then(|d| d.get(key))
                        .and_then(Value::as_i64)
                        .map_or_else(|| "—".to_owned(), |n| n.to_string())
                };
                let end = if job.finished > 0 {
                    job.finished
                } else {
                    now()
                };
                vec![
                    (
                        "Progress",
                        if job.planned > 0 {
                            format!("{} / {}", job.done, job.planned)
                        } else {
                            job.done.to_string()
                        },
                    ),
                    (
                        "Percent",
                        if job.planned > 0 {
                            format!("{}%", job.done * 100 / job.planned)
                        } else {
                            "—".into()
                        },
                    ),
                    ("Rows", count("rows")),
                    ("Anomalies", count("anomalies")),
                    (
                        "Elapsed",
                        if job.created > 0 {
                            duration(end - job.created)
                        } else {
                            "—".into()
                        },
                    ),
                ]
            }
        };
        let bar = job.filter(|j| j.planned > 0).map(|j| {
            div()
                .w_full()
                .pt_1()
                .child(self.progress(j.done, j.planned, cx))
        });
        v_flex().px_3().pb_2().child(
            h_flex()
                .flex_wrap()
                .children(cells.into_iter().map(|(label, value)| {
                    h_flex()
                        .w(relative(0.5))
                        .h(px(24.))
                        .gap_2()
                        .child(
                            div()
                                .text_color(t.muted_foreground)
                                .child(format!("{label}:")),
                        )
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(value))
                }))
                .children(bar),
        )
    }

    fn serious_issues(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let rows = serious_order(&self.issues, Some("passive"));
        if rows.is_empty() {
            return div()
                .p_3()
                .text_color(t.muted_foreground)
                .child("No passive findings yet. Browse through the proxy to audit traffic.");
        }
        let count = rows.len();
        let owner = cx.entity();
        let selected = self.issue;
        let list = uniform_list("dash-issues", count, move |range, _, cx| {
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
                            .id(("dash-issue", i))
                            .w_full()
                            .h(m.row)
                            .px_3()
                            .gap_3()
                            .typeset(CALLOUT)
                            .when(i % 2 == 1, |el| el.bg(t.table_even))
                            .when(active, |el| el.bg(t.list_active))
                            .when(!active, |el| el.hover(move |el| el.bg(hover)))
                            .child(
                                div()
                                    .flex_none()
                                    .size(px(8.))
                                    .rounded_full()
                                    .bg(severity_color(&issue.sev, cx)),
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
                                    .w(px(180.))
                                    .flex_none()
                                    .truncate()
                                    .child(issue.host.clone()),
                            )
                            .child(
                                div()
                                    .w(px(150.))
                                    .flex_none()
                                    .truncate()
                                    .child(events::local_time(issue.ts, "%H:%M:%S %-d %b %Y")),
                            )
                            .on_click(move |_, window, cx| {
                                owner.update(cx, |app, cx| {
                                    app.dash_tab = DashTab::Issues;
                                    app.select_issue(id, window, cx);
                                })
                            }),
                    )
                })
                .collect()
        })
        .w_full()
        .flex_1()
        .min_h_0();
        v_flex()
            .flex_1()
            .min_h_0()
            .bg(t.background)
            .child(
                h_flex()
                    .flex_none()
                    .h(m.row)
                    .px_3()
                    .gap_3()
                    .bg(t.table_head)
                    .child(div().w(px(8.)).flex_none())
                    .child(div().flex_1().child("Issue type"))
                    .child(div().w(px(180.)).flex_none().child("Host"))
                    .child(div().w(px(150.)).flex_none().child("Time")),
            )
            .child(list)
    }

    fn recent_requests(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let traffic = self.traffic.read(cx);
        if traffic.rows.is_empty() {
            return div()
                .p_3()
                .text_color(t.muted_foreground)
                .child("No requests captured yet.");
        }
        let cell = |w: f32| div().w(px(w)).flex_none().truncate();
        let rows = traffic
            .rows
            .iter()
            .rev()
            .take(RECENT_ROWS)
            .enumerate()
            .map(|(i, r)| {
                let (path, query) = path_query(&r.url);
                let target = if query.is_empty() {
                    path.to_owned()
                } else {
                    format!("{path}?{query}")
                };
                h_flex()
                    .flex_none()
                    .h(m.row)
                    .px_3()
                    .gap_2()
                    .typeset(CALLOUT)
                    .when(i % 2 == 1, |el| el.bg(t.table_even))
                    .child(cell(52.).child(r.n.to_string()))
                    .child(cell(64.).child(r.m.clone()))
                    .child(cell(140.).child(host_of(&r.url).to_owned()))
                    .child(div().flex_1().min_w_0().truncate().child(target))
                    .child(cell(56.).child(if r.s == 0 {
                        "—".into()
                    } else {
                        r.s.to_string()
                    }))
                    .child(cell(72.).child(r.len.to_string()))
                    .child(cell(80.).child(events::local_time(r.t, "%H:%M:%S")))
            });
        v_flex()
            .flex_1()
            .min_h_0()
            .bg(t.background)
            .child(
                h_flex()
                    .flex_none()
                    .h(m.row)
                    .px_3()
                    .gap_2()
                    .bg(t.table_head)
                    .child(cell(52.).child("#"))
                    .child(cell(64.).child("Method"))
                    .child(cell(140.).child("Host"))
                    .child(div().flex_1().child("Path"))
                    .child(cell(56.).child("Status"))
                    .child(cell(72.).child("Length"))
                    .child(cell(80.).child("Time")),
            )
            .child(
                v_flex()
                    .id("dash-requests")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(rows),
            )
    }

    fn job_result(&self, job: Option<&Job>, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let result = self
            .task_detail
            .as_ref()
            .and_then(|d| d.get("result"))
            .filter(|r| !r.is_null())
            .map(|r| serde_json::to_string_pretty(r).unwrap_or_default());
        let error = job.map(|j| j.error.clone()).filter(|e| !e.is_empty());
        v_flex()
            .flex_1()
            .min_h_0()
            .when_some(error, |el, e| el.child(widgets::banner(e, t.danger)))
            .child(match result {
                Some(result) => div()
                    .id("task-result")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_2()
                    .bg(t.background)
                    .font_family(t.mono_font_family.clone())
                    .text_size(t.mono_font_size)
                    .child(SelectableText::new("task-result-text", result))
                    .into_any_element(),
                None => div()
                    .p_3()
                    .text_color(t.muted_foreground)
                    .child("No result yet.")
                    .into_any_element(),
            })
    }

    /// The selected task's event lines; `full` adds the level column and a header.
    fn log_list(&self, full: bool, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = self.metrics;
        let mut rows = task_log(&self.connection.events, self.task);
        if rows.len() > LOG_ROWS {
            rows.drain(..rows.len() - LOG_ROWS);
        }
        if rows.is_empty() {
            return div()
                .p_3()
                .text_color(t.muted_foreground)
                .child("Nothing logged for this task yet.");
        }
        let count = rows.len();
        let owner = cx.entity();
        let row_h = if full { m.row } else { px(18.) };
        let list = uniform_list(
            if full { "dash-log-full" } else { "dash-log" },
            count,
            move |range, _, cx| {
                let app = owner.read(cx);
                let t = cx.theme();
                range
                    .filter_map(|i| {
                        let e = app.connection.events.rows.get(rows[i])?;
                        let color = match e.level {
                            Level::Info => t.foreground,
                            Level::Warning => t.warning,
                            Level::Error => t.danger,
                        };
                        let time = events::local_time(e.at, "%H:%M:%S");
                        Some(
                            h_flex()
                                .id(("dash-log-row", i))
                                .w_full()
                                .h(row_h)
                                .px_3()
                                .gap_3()
                                .font_family(t.mono_font_family.clone())
                                .typeset(CAPTION)
                                .text_color(color)
                                .when(full && i % 2 == 1, |el| el.bg(t.table_even))
                                .child(div().flex_none().w(px(64.)).child(time))
                                .when(full, |el| {
                                    el.child(div().flex_none().w(px(64.)).child(match e.level {
                                        Level::Info => "Info",
                                        Level::Warning => "Warning",
                                        Level::Error => "Error",
                                    }))
                                })
                                .child(
                                    div().flex_1().min_w_0().truncate().child(e.message.clone()),
                                ),
                        )
                    })
                    .collect()
            },
        )
        .w_full()
        .flex_1()
        .min_h_0();
        v_flex()
            .size_full()
            .min_h_0()
            .bg(t.background)
            .when(full, |el| {
                el.rounded(px(6.))
                    .border_1()
                    .border_color(t.border)
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .flex_none()
                            .h(m.row)
                            .px_3()
                            .gap_3()
                            .bg(t.table_head)
                            .child(div().w(px(64.)).flex_none().child("Time"))
                            .child(div().w(px(64.)).flex_none().child("Level"))
                            .child(div().flex_1().child("Message")),
                    )
            })
            .child(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    fn issue(id: i64, sev: &str, ts: i64, source: &str) -> Issue {
        Issue {
            id,
            sev: sev.into(),
            ts,
            source: source.into(),
            ..Issue::default()
        }
    }

    #[test]
    fn job_mentions() {
        assert!(mentions_job("kage://job/12 done rows=3", 12));
        assert!(!mentions_job("kage://job/123 done", 12));
        assert!(mentions_job("x kage://job/5", 5));
        assert!(mentions_job("kage://job/123 then kage://job/12", 12));
    }

    #[test]
    fn serious_first() {
        let issues = [
            issue(1, "low", 9, "passive"),
            issue(2, "high", 1, "passive"),
            issue(3, "high", 5, "passive"),
            issue(4, "critical", 7, "agent"),
        ];
        assert_eq!(serious_order(&issues, Some("passive")), [2, 1, 0]);
        assert_eq!(serious_order(&issues, None), [3, 2, 1, 0]);
        assert_eq!(severity_counts(issues.iter()), [3, 0, 1, 0]);
    }

    #[test]
    fn logs_by_task() {
        let mut events = Events::default();
        events.push(
            Level::Info,
            "issue",
            "KAGE-EVENT issue #3 high x source=passive",
        );
        events.push(Level::Warning, "held", "KAGE-EVENT held kage://x/1");
        events.push(
            Level::Info,
            "job-done",
            "KAGE-EVENT job-done kage://job/7 rows=2",
        );
        assert_eq!(task_log(&events, TaskRef::LiveAudit), [0]);
        assert_eq!(task_log(&events, TaskRef::LiveCapture), [1]);
        assert_eq!(task_log(&events, TaskRef::Job(7)), [2]);
        assert!(task_log(&events, TaskRef::Job(8)).is_empty());
    }

    #[test]
    fn job_state_filter() {
        let job = |id: i64, state: &str| Job {
            id,
            state: state.into(),
            kind: "intruder".into(),
            ..Job::default()
        };
        assert!(job_matches(&job(1, "cancelled"), 4, ""));
        assert!(!job_matches(&job(1, "running"), 4, ""));
        assert!(job_matches(&job(1, "running"), 1, "INTRU"));
        assert!(job_matches(&job(7, "done"), 0, "#7"));
        assert!(!job_matches(&job(8, "done"), 0, "#7"));
    }

    #[test]
    fn partial_jobs_restartable_and_live_audit_title_reflects_scope() {
        for s in ["done", "partial", "failed", "cancelled", "interrupted"] {
            assert!(can_restart_job(s), "{s} should be restartable");
        }
        for s in ["running", "paused", "queued", ""] {
            assert!(!can_restart_job(s), "{s} should not be restartable");
        }
        assert_eq!(
            live_audit_title(None),
            "Live audit from Proxy (all traffic)"
        );
        let all = LiveCfg::from_show(&json!({"effective": {"scan": {"passive_scope": "all"}}}));
        assert_eq!(
            live_audit_title(Some(&all)),
            "Live audit from Proxy (all traffic)"
        );
        let in_scope = LiveCfg::from_show(&json!({"effective": {"scan": {"passive_scope": "in"}}}));
        assert_eq!(
            live_audit_title(Some(&in_scope)),
            "Live audit from Proxy (in scope)"
        );
    }
}

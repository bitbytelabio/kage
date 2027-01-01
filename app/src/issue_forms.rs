//! New issue… (`issue.add`) and Export report… (`issue.report`) dialogs.

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::{Editor, EditorState, InputState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::{
    field, fill, identity,
    message::downloads_dir,
    shared::{self, Shared, ToolEvent},
    transfer, widgets,
};

pub(super) const STATES: [&str; 5] = ["new", "confirmed", "false_positive", "fixed", "reported"];
pub(super) const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];
pub(super) const CONFIDENCES: [&str; 3] = ["certain", "firm", "tentative"];
const FORMATS: [&str; 5] = ["HTML", "Markdown", "SARIF", "JSON", "PDF"];
const FORMAT_ARGS: [(&str, &str); 5] = [
    ("html", "html"),
    ("md", "md"),
    ("sarif", "sarif"),
    ("json", "json"),
    ("pdf", "pdf"),
];
const MIN_SEVERITIES: [&str; 6] = ["Any", "info", "low", "medium", "high", "critical"];
const REPORT_STATES: [&str; 6] = [
    "Any",
    "new",
    "confirmed",
    "false_positive",
    "fixed",
    "reported",
];
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum ReportSource {
    #[default]
    All,
    Passive,
    Active,
    Authz,
    Agent,
}

impl ReportSource {
    const ALL: [Self; 5] = [
        Self::All,
        Self::Passive,
        Self::Active,
        Self::Authz,
        Self::Agent,
    ];
    const LABELS: [&'static str; 5] = ["All", "Passive", "Active", "Authz", "Agent"];

    fn arg(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Passive => Some("passive"),
            Self::Active => Some("active"),
            Self::Authz => Some("authz"),
            Self::Agent => Some("agent"),
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|&s| s == self).unwrap_or(0)
    }

    fn from_index(i: usize) -> Self {
        Self::ALL.get(i).copied().unwrap_or_default()
    }
}

const SCOPES: [&str; 2] = ["In scope", "All"];

fn editor(placeholder: &'static str, window: &mut Window, cx: &mut App) -> Entity<EditorState> {
    cx.new(|cx| {
        EditorState::new(window, cx)
            .soft_wrap(true)
            .placeholder(placeholder)
    })
}

fn boxed(state: &Entity<EditorState>, name: &'static str, cx: &App) -> Div {
    div()
        .h(px(80.))
        .rounded(px(6.))
        .border_1()
        .border_color(cx.theme().border)
        .overflow_hidden()
        .child(
            Editor::new(state)
                .bordered(false)
                .aria_label(name)
                .h(relative(1.)),
        )
}

fn row(label: &'static str, cx: &App) -> Div {
    h_flex().gap_2().child(
        div()
            .w(px(100.))
            .flex_none()
            .child(widgets::label(label, cx)),
    )
}

/// The `issue.add` arguments, or what is missing.
fn add_args(
    title: &str,
    severity: usize,
    confidence: usize,
    texts: [(&str, String); 5],
) -> Result<Value, String> {
    if title.trim().is_empty() {
        return Err("Enter a title.".to_owned());
    }
    let mut args = json!({
        "title": title.trim(),
        "severity": SEVERITIES[severity],
        "confidence": CONFIDENCES[confidence],
    });
    for (key, value) in texts {
        let value = value.trim();
        if !value.is_empty() {
            args[key] = json!(value);
        }
    }
    Ok(args)
}

/// Interprets an `issue.add` reply: `Ok(notice)` when filed, `Err(reason)` when dropped by an
/// alert filter.
fn issue_add_outcome(v: &Value) -> Result<String, String> {
    if v["dropped"].as_bool() == Some(true) {
        let reason = v["reason"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("Dropped by scan alert filter");
        return Err(reason.to_owned());
    }
    Ok(format!(
        "Filed issue {}",
        v["id"]
            .as_i64()
            .map_or_else(|| v["issue"].to_string(), |n| format!("#{n}"))
    ))
}

/// Keeps the selected browser profile across a `browser.ls` refresh (0 = Session default).
fn remap_browser(old: &[String], new: &[String], selected: usize) -> usize {
    selected
        .checked_sub(1)
        .and_then(|i| old.get(i))
        .and_then(|name| new.iter().position(|n| n == name))
        .map_or(0, |i| i + 1)
}

pub(super) struct NewIssueForm {
    title: Entity<InputState>,
    severity: usize,
    confidence: usize,
    cwe: Entity<InputState>,
    exchange: Entity<InputState>,
    detail: Entity<EditorState>,
    evidence: Entity<EditorState>,
    remediation: Entity<EditorState>,
    error: Option<String>,
    task: Option<Task<()>>,
}

impl EventEmitter<ToolEvent> for NewIssueForm {}

impl NewIssueForm {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            title: field("Title", window, cx),
            severity: 2,
            confidence: 1,
            cwe: field("79, 352", window, cx),
            exchange: field("Exchange id (optional)", window, cx),
            detail: editor("What is wrong", window, cx),
            evidence: editor("Request/response excerpt", window, cx),
            remediation: editor("How to fix", window, cx),
            error: None,
            task: None,
        }
    }

    /// Forgets the previous project's draft.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for input in [&self.title, &self.cwe, &self.exchange] {
            fill(input, "", window, cx);
        }
        for e in [&self.detail, &self.evidence, &self.remediation] {
            e.update(cx, |e, cx| e.set_value("", window, cx));
        }
        self.severity = 2;
        self.confidence = 1;
        self.error = None;
        self.task = None;
        cx.notify();
    }

    /// Opens empty, on `exchange` when filed from History.
    pub(super) fn open(
        &mut self,
        exchange: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        for input in [&self.title, &self.cwe] {
            fill(input, "", window, cx);
        }
        fill(&self.exchange, exchange.unwrap_or_default(), window, cx);
        for e in [&self.detail, &self.evidence, &self.remediation] {
            e.update(cx, |e, cx| e.set_value("", window, cx));
        }
        self.title.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = |i: &Entity<InputState>| i.read(cx).value().to_string();
        let body = |e: &Entity<EditorState>| e.read(cx).value().to_string();
        let args = add_args(
            &text(&self.title),
            self.severity,
            self.confidence,
            [
                ("cwe", text(&self.cwe)),
                ("exchange", text(&self.exchange)),
                ("detail", body(&self.detail)),
                ("evidence", body(&self.evidence)),
                ("remediation", body(&self.remediation)),
            ],
        );
        let args = match args {
            Ok(a) => a,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "issue.add",
            args,
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.task = None;
                match result.and_then(|v| issue_add_outcome(&v)) {
                    Ok(msg) => cx.emit(ToolEvent::Info(msg)),
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }
}

impl Render for NewIssueForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        v_flex()
            .size_full()
            .p_4()
            .gap_2()
            .child(widgets::heading("New issue", cx))
            .child(
                row("Title *", cx).child(div().flex_1().child(widgets::input(
                    &self.title,
                    "Title",
                    cx,
                ))),
            )
            .child(
                row("Severity *", cx)
                    .child(widgets::choice(
                        "ni-sev",
                        &SEVERITIES,
                        self.severity,
                        cx,
                        |v, i, _, cx| {
                            v.severity = i;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("Confidence", cx))
                    .child(widgets::choice(
                        "ni-conf",
                        &CONFIDENCES,
                        self.confidence,
                        cx,
                        |v, i, _, cx| {
                            v.confidence = i;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("CWE", cx))
                    .child(
                        div()
                            .w(px(100.))
                            .child(widgets::input(&self.cwe, "CWE", cx)),
                    ),
            )
            .child(
                row("Exchange", cx).child(div().flex_1().child(widgets::input(
                    &self.exchange,
                    "Exchange",
                    cx,
                ))),
            )
            .child(row("Detail", cx).child(div().flex_1().child(boxed(&self.detail, "Detail", cx))))
            .child(row("Evidence", cx).child(div().flex_1().child(boxed(
                &self.evidence,
                "Evidence",
                cx,
            ))))
            .child(
                row("Remediation", cx).child(div().flex_1().child(boxed(
                    &self.remediation,
                    "Remediation",
                    cx,
                ))),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(div().flex_1())
            .child(
                h_flex().justify_end().child(
                    widgets::button("ni-add", "File issue", cx)
                        .primary()
                        .disabled(self.task.is_some())
                        .on_click(cx.listener(|v, _, window, cx| v.submit(window, cx))),
                ),
            )
    }
}

/// The `issue.report` filters (no `format` or `out`).
fn report_filters(
    host: &str,
    severity: usize,
    state: usize,
    source: ReportSource,
    fp: bool,
    all_scope: bool,
) -> Value {
    let mut args = json!({"scope": if all_scope { "all" } else { "in" }});
    if !host.trim().is_empty() {
        args["host"] = json!(host.trim());
    }
    if severity > 0 {
        args["severity"] = json!(MIN_SEVERITIES[severity]);
    }
    if state > 0 {
        args["state"] = json!(REPORT_STATES[state]);
    }
    if let Some(src) = source.arg() {
        args["source"] = json!(src);
    }
    if fp {
        args["fp"] = json!(true);
    }
    args
}

pub(super) struct ReportForm {
    format: usize,
    host: Entity<InputState>,
    severity: usize,
    state: usize,
    source: ReportSource,
    fp: bool,
    scope: usize,
    browsers: Vec<String>,
    browser: usize,
    error: Option<String>,
    task: Option<Task<()>>,
}

impl EventEmitter<ToolEvent> for ReportForm {}

impl ReportForm {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            format: 0,
            host: field("Host (all when empty)", window, cx),
            severity: 0,
            state: 0,
            source: ReportSource::All,
            fp: false,
            scope: 0,
            browsers: Vec::new(),
            browser: 0,
            error: None,
            task: None,
        }
    }

    /// Forgets the previous project's browsers and entries.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        fill(&self.host, "", window, cx);
        self.format = 0;
        self.severity = 0;
        self.state = 0;
        self.source = ReportSource::All;
        self.fp = false;
        self.scope = 0;
        self.browsers.clear();
        self.browser = 0;
        self.error = None;
        self.task = None;
        cx.notify();
    }

    pub(super) fn open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        self.task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move { identity::names(&mut api, "browser.ls", "name").await },
            |view: &mut Self, result: Result<Vec<String>, String>, _, cx| {
                view.task = None;
                if let Ok(names) = result {
                    view.browser = remap_browser(&view.browsers, &names, view.browser);
                    view.browsers = names;
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(site) = cx.global::<Shared>().site.clone() else {
            self.error = Some("Not connected to a project".into());
            cx.notify();
            return;
        };
        let (format, ext) = FORMAT_ARGS[self.format];
        let mut args = report_filters(
            &self.host.read(cx).value(),
            self.severity,
            self.state,
            self.source,
            self.fp,
            self.scope == 1,
        );
        args["format"] = json!(format);
        if format == "pdf"
            && let Some(b) = self
                .browser
                .checked_sub(1)
                .and_then(|i| self.browsers.get(i))
        {
            args["browser"] = json!(b);
        }
        let name = format!("{}-report.{ext}", site.name());
        let choice = cx.prompt_for_new_path(&downloads_dir(), Some(&name));
        let ext = ext.to_owned();
        self.task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let Ok(Some(dest)) = choice.await.map_err(|e| e.to_string())? else {
                    return Ok(None);
                };
                let shown = dest.display().to_string();
                transfer::export_staged(site, &ext, dest, |out| async move {
                    args["out"] = json!(out);
                    super::live::call::<Value>(&mut api, false, "issue.report", args).await
                })
                .await?;
                Ok(Some(shown))
            },
            |view: &mut Self, result: Result<Option<String>, String>, _, cx| {
                view.task = None;
                match result {
                    Ok(Some(path)) => cx.emit(ToolEvent::Info(format!("Report saved to {path}"))),
                    Ok(None) => {}
                    Err(e) => view.error = Some(format!("Export report: {e}")),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }
}

impl Render for ReportForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let browsers: Vec<SharedString> = std::iter::once(SharedString::from("Session default"))
            .chain(self.browsers.iter().map(|b| b.clone().into()))
            .collect();
        v_flex()
            .size_full()
            .p_4()
            .gap_2()
            .child(widgets::heading("Export report", cx))
            .child(row("Format", cx).child(widgets::choice(
                "rep-format",
                &FORMATS,
                self.format,
                cx,
                |v, i, _, cx| {
                    v.format = i;
                    cx.notify();
                },
            )))
            .child(
                row("Host", cx).child(div().flex_1().child(widgets::input(&self.host, "Host", cx))),
            )
            .child(
                row("Min severity", cx)
                    .child(widgets::choice(
                        "rep-sev",
                        &MIN_SEVERITIES,
                        self.severity,
                        cx,
                        |v, i, _, cx| {
                            v.severity = i;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("State", cx))
                    .child(widgets::choice(
                        "rep-state",
                        &REPORT_STATES,
                        self.state,
                        cx,
                        |v, i, _, cx| {
                            v.state = i;
                            cx.notify();
                        },
                    )),
            )
            .child(row("Source", cx).child(widgets::choice(
                "rep-source",
                &ReportSource::LABELS,
                self.source.index(),
                cx,
                |v, i, _, cx| {
                    v.source = ReportSource::from_index(i);
                    cx.notify();
                },
            )))
            .child(
                row("Scope", cx)
                    .child(widgets::choice(
                        "rep-scope",
                        &SCOPES,
                        self.scope,
                        cx,
                        |v, i, _, cx| {
                            v.scope = i;
                            cx.notify();
                        },
                    ))
                    .child(
                        Checkbox::new("rep-fp")
                            .label("Include false positives")
                            .checked(self.fp)
                            .on_click(cx.listener(|v, on: &bool, _, cx| {
                                v.fp = *on;
                                cx.notify();
                            })),
                    ),
            )
            .when(FORMATS[self.format] == "PDF", |el| {
                el.child(row("Browser profile", cx).child(widgets::choice_list(
                    "rep-browser",
                    browsers,
                    self.browser,
                    cx,
                    |v, i, _, cx| {
                        v.browser = i;
                        cx.notify();
                    },
                )))
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(div().flex_1())
            .child(
                h_flex().justify_end().child(
                    widgets::button("rep-export", "Export…", cx)
                        .primary()
                        .disabled(self.task.is_some())
                        .on_click(cx.listener(|v, _, window, cx| v.export(window, cx))),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn issue_and_report_args() {
        assert!(add_args(" ", 2, 1, Default::default()).is_err());
        let args = add_args(
            "IDOR",
            3,
            0,
            [
                ("cwe", "639".into()),
                ("exchange", String::new()),
                ("detail", " x ".into()),
                ("evidence", String::new()),
                ("remediation", String::new()),
            ],
        )
        .expect("args");
        assert_eq!(
            args,
            json!({"title": "IDOR", "severity": "high", "confidence": "certain", "cwe": "639", "detail": "x"})
        );
        assert_eq!(
            report_filters("", 0, 0, ReportSource::All, false, false),
            json!({"scope": "in"})
        );
        assert_eq!(
            report_filters(" a.test ", 4, 2, ReportSource::Authz, true, true),
            json!({"scope": "all", "host": "a.test", "severity": "high", "state": "confirmed", "source": "authz", "fp": true})
        );
        for (source, expected) in [
            (ReportSource::Passive, "passive"),
            (ReportSource::Active, "active"),
            (ReportSource::Authz, "authz"),
            (ReportSource::Agent, "agent"),
        ] {
            assert_eq!(
                report_filters("", 0, 0, source, false, false)["source"],
                expected
            );
        }
    }

    #[test]
    fn issue_add_outcome_handles_dropped_and_filed() {
        assert_eq!(
            issue_add_outcome(&json!({"dropped": true, "reason": "a scan filter drops it"})),
            Err("a scan filter drops it".to_owned())
        );
        assert_eq!(
            issue_add_outcome(&json!({"dropped": true})),
            Err("Dropped by scan alert filter".to_owned())
        );
        assert_eq!(
            issue_add_outcome(&json!({"id": 42})),
            Ok("Filed issue #42".to_owned())
        );
    }

    #[test]
    fn remap_browser_preserves_selection_by_name() {
        let old = vec!["a".to_owned(), "b".to_owned()];
        let reordered = vec!["b".to_owned(), "c".to_owned()];
        assert_eq!(remap_browser(&old, &reordered, 0), 0);
        assert_eq!(remap_browser(&old, &reordered, 2), 1);
        assert_eq!(remap_browser(&old, &["a".to_owned()], 2), 0);
        assert_eq!(remap_browser(&old, &[], 1), 0);
        assert_eq!(remap_browser(&old, &reordered, 9), 0);
    }
}

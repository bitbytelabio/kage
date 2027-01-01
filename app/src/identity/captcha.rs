//! Captcha: 2Captcha usage, widget detection and solving (tokens or images).

use base64::Engine as _;
use gpui::{
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::InputState,
        radio::Radio,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::super::{
    field,
    grid::{self, Grid, GridRow},
    live,
    shared::{self, ToolEvent},
    widgets,
};
use super::names;

/// What `captcha.*` answers without a 2Captcha key (`captcha_unconfigured`).
const NO_KEY: &str = "no 2Captcha API key";
/// Image captchas 2Captcha takes.
const MAX_IMAGE: usize = 4 << 20;

/// "Set the key" pressed: the Identity view shows its Secrets tab.
pub(in crate::desktop) struct OpenSecrets;

/// The usage strip text of a `captcha.usage` meta.
fn usage_line(meta: &Value) -> String {
    let n = |k: &str| meta[k].as_i64().unwrap_or(0);
    format!(
        "Today {}/{} · solved {} · failed {} · reports {}",
        n("today"),
        n("cap"),
        n("solved"),
        n("failed"),
        n("reports")
    )
}

/// The token-mode `captcha.solve` arguments for detected widget `w` on page `url`.
fn token_args(w: &Value, url: &str, profile: Option<&str>, inject: bool) -> Value {
    let mut args = json!({
        "type": w["kind"],
        "sitekey": w["sitekey"],
        "url": url,
        "enterprise": w["enterprise"].as_bool().unwrap_or(false),
        "invisible": w["invisible"].as_bool().unwrap_or(false),
    });
    if let Some(action) = w["action"].as_str().filter(|a| !a.is_empty()) {
        args["action"] = json!(action);
    }
    if let Some(p) = profile {
        args["profile"] = json!(p);
        args["inject"] = json!(inject);
    }
    args
}

pub(in crate::desktop) struct CaptchaPanel {
    /// `captcha.usage` meta, and its per-session rows.
    usage: Value,
    usage_table: Entity<TableState<Grid>>,
    /// The vault lists no 2Captcha key (or a call said so).
    no_key: bool,
    /// Detect from: 0 = a recorded exchange, 1 = a running browser profile.
    source: usize,
    exchange: Entity<InputState>,
    profiles: Vec<String>,
    profile: usize,
    widgets: Vec<Value>,
    widget_table: Entity<TableState<Grid>>,
    widget: Option<usize>,
    /// The page the widgets were found on (`meta.url`).
    page_url: String,
    /// Solve: 0 = the selected widget's token, 1 = an image.
    mode: usize,
    inject: bool,
    /// The picked image as base64.
    image: Option<String>,
    kind: usize,
    comment: Entity<InputState>,
    result: Option<Value>,
    reported: bool,
    usage_task: Option<Task<()>>,
    detect_task: Option<Task<()>>,
    solve_task: Option<Task<()>>,
    report_task: Option<Task<()>>,
    file_task: Option<Task<()>>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for CaptchaPanel {}
impl EventEmitter<OpenSecrets> for CaptchaPanel {}

impl CaptchaPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let usage_table = grid::state(
            Grid::new(&[
                ("Session", 220.),
                ("Solved", 80.),
                ("Failed", 80.),
                ("Reports", 80.),
            ]),
            window,
            cx,
        );
        let widget_table = grid::state(
            Grid::new(&[
                ("Kind", 120.),
                ("Sitekey", 300.),
                ("Enterprise", 90.),
                ("Invisible", 90.),
                ("Action", 120.),
            ]),
            window,
            cx,
        );
        let subscriptions = vec![cx.subscribe_in(
            &widget_table,
            window,
            |view, table, e: &TableEvent, _, cx| {
                if let TableEvent::SelectRow(row) = e {
                    view.widget = table.read(cx).delegate().key(*row);
                    cx.notify();
                }
            },
        )];
        Self {
            usage: Value::Null,
            usage_table,
            no_key: false,
            source: 0,
            exchange: field("Exchange id or kage://ex/… handle", window, cx),
            profiles: Vec::new(),
            profile: 0,
            widgets: Vec::new(),
            widget_table,
            widget: None,
            page_url: String::new(),
            mode: 0,
            inject: false,
            image: None,
            kind: 0,
            comment: field("Instructions for the worker (optional)", window, cx),
            result: None,
            reported: false,
            usage_task: None,
            detect_task: None,
            solve_task: None,
            report_task: None,
            file_task: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    /// A captcha was solved or reported somewhere.
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        *self = Self::new(window, cx);
        cx.notify();
    }

    /// Usage, whether a key is set, and the browser profiles.
    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.usage_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let usage: Value = live::call(&mut api, true, "captcha.usage", json!({})).await?;
                let profiles = names(&mut api, "browser.ls", "name")
                    .await
                    .unwrap_or_default();
                Ok((usage, profiles))
            },
            |view: &mut Self, result: Result<(Value, Vec<String>), String>, _, cx| {
                view.usage_task = None;
                match result {
                    Ok((usage, profiles)) => {
                        let configured = usage["meta"]["configured"].as_bool().unwrap_or(true);
                        view.usage = usage;
                        view.no_key = !configured;
                        let current = view.profiles.get(view.profile).cloned();
                        view.profile = current
                            .and_then(|p| profiles.iter().position(|x| *x == p))
                            .unwrap_or(0);
                        view.profiles = profiles;
                        view.update_usage(cx);
                    }
                    Err(e) => view.fail(e),
                }
            },
        ));
    }

    fn fail(&mut self, e: String) {
        if e.contains(NO_KEY) {
            self.no_key = true;
        } else {
            self.error = Some(e);
        }
    }

    fn update_usage(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self.usage["items"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
            .map(|(i, r)| {
                let n = |k: &str| r[k].as_i64().unwrap_or(0);
                GridRow::new(
                    i,
                    [
                        r["session"].as_str().unwrap_or_default().to_owned(),
                        n("solved").to_string(),
                        n("failed").to_string(),
                        n("reports").to_string(),
                    ],
                )
            })
            .collect();
        self.usage_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            cx.notify();
        });
        cx.notify();
    }

    fn balance(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        self.usage_task = Some(shared::request(
            window,
            cx,
            true,
            "captcha.usage",
            json!({"balance": true}),
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.usage_task = None;
                match result {
                    Ok(usage) => {
                        let configured = usage["meta"]["configured"].as_bool().unwrap_or(true);
                        view.usage = usage;
                        view.no_key = !configured;
                        view.update_usage(cx);
                    }
                    Err(e) => view.fail(e),
                }
            },
        ));
        cx.notify();
    }

    fn profile_name(&self) -> Option<&str> {
        (self.source == 1)
            .then(|| self.profiles.get(self.profile).map(String::as_str))
            .flatten()
    }

    fn detect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let args = match self.profile_name() {
            Some(p) => json!({"profile": p}),
            None if self.source == 1 => {
                self.error = Some("Start a browser profile first (Browser tool).".into());
                cx.notify();
                return;
            }
            None => {
                let from = self.exchange.read(cx).value().trim().to_owned();
                if from.is_empty() {
                    self.error = Some("Enter the exchange whose page has the captcha.".into());
                    cx.notify();
                    return;
                }
                json!({"from": from})
            }
        };
        self.error = None;
        self.detect_task = Some(shared::request(
            window,
            cx,
            false,
            "captcha.detect",
            args,
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.detect_task = None;
                match result {
                    Ok(v) => {
                        view.widgets = v["items"].as_array().cloned().unwrap_or_default();
                        view.page_url = v["meta"]["url"].as_str().unwrap_or_default().to_owned();
                        view.widget = (!view.widgets.is_empty()).then_some(0);
                        view.update_widgets(cx);
                    }
                    Err(e) => view.fail(e),
                }
            },
        ));
        cx.notify();
    }

    fn update_widgets(&mut self, cx: &mut Context<Self>) {
        let yes = |v: &Value| if v.as_bool() == Some(true) { "✓" } else { "" };
        let rows: Vec<GridRow> = self
            .widgets
            .iter()
            .enumerate()
            .map(|(i, w)| {
                GridRow::new(
                    i,
                    [
                        w["kind"].as_str().unwrap_or_default().to_owned(),
                        w["sitekey"].as_str().unwrap_or_default().to_owned(),
                        yes(&w["enterprise"]).to_owned(),
                        yes(&w["invisible"]).to_owned(),
                        w["action"].as_str().unwrap_or_default().to_owned(),
                    ],
                )
            })
            .collect();
        let selected = self.widget;
        self.widget_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|k| t.delegate().index_of(k)) {
                Some(row) => t.set_selected_row(row, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn pick_image(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file_task = Some(shared::pick_file(
            window,
            cx,
            |view: &mut Self, result, _, cx| {
                view.file_task = None;
                match result {
                    Ok(Some(bytes)) if bytes.len() > MAX_IMAGE => {
                        view.error = Some("The image is over 4 MiB.".into());
                    }
                    Ok(Some(bytes)) => {
                        view.image = Some(base64::engine::general_purpose::STANDARD.encode(bytes));
                        view.error = None;
                    }
                    Ok(None) => {}
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn kinds(&self) -> Vec<String> {
        self.usage["meta"]["kinds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| k.as_str().map(str::to_owned))
            .collect()
    }

    fn solve(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let args = if self.mode == 0 {
            let Some(w) = self.widget.and_then(|i| self.widgets.get(i)) else {
                self.error = Some("Detect a captcha and select it first.".into());
                cx.notify();
                return;
            };
            token_args(w, &self.page_url, self.profile_name(), self.inject)
        } else {
            let Some(image) = self.image.clone() else {
                self.error = Some("Pick the captcha image first.".into());
                cx.notify();
                return;
            };
            let mut args = json!({"image": image});
            if let Some(kind) = self.kinds().get(self.kind) {
                args["kind"] = json!(kind);
            }
            let comment = self.comment.read(cx).value().trim().to_owned();
            if !comment.is_empty() {
                args["comment"] = json!(comment);
            }
            args
        };
        self.error = None;
        self.result = None;
        self.reported = false;
        self.solve_task = Some(shared::request_abortable(
            window,
            cx,
            true,
            "captcha.solve",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.solve_task = None;
                match result {
                    Ok(v) => view.result = Some(v),
                    Err(e) => view.fail(e),
                }
                view.refresh(window, cx);
            },
        ));
        cx.notify();
    }

    fn report(&mut self, correct: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(task) = self.result.as_ref().and_then(|r| r["task_id"].as_i64()) else {
            return;
        };
        self.report_task = Some(shared::request(
            window,
            cx,
            true,
            "captcha.report",
            json!({"task_id": task, "correct": correct}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.report_task = None;
                match result {
                    Ok(_) => {
                        view.reported = true;
                        view.refresh(window, cx);
                    }
                    Err(e) => view.fail(e),
                }
            },
        ));
        cx.notify();
    }

    // MARK: Rendering

    fn result_card(&self, r: &Value, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let answer =
            r["token"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| match &r["solution"] {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                });
        let copy = answer.clone();
        let reporting = self.report_task.is_some();
        v_flex()
            .gap_1()
            .p_3()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .child(widgets::heading("Solution", cx))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(answer),
                    )
                    .child(
                        widgets::button("captcha-copy", "Copy", cx)
                            .ghost()
                            .icon(IconName::Copy)
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(copy.clone()));
                            })),
                    ),
            )
            .child(widgets::prop(
                "Cost",
                r["cost"].as_str().unwrap_or_default().to_owned(),
                cx,
            ))
            .child(widgets::prop("Task id", r["task_id"].to_string(), cx))
            .when(!r["injected"].is_null(), |el| {
                el.child(widgets::prop("Injected", r["injected"].to_string(), cx))
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::label("Did the site accept it?", cx))
                    .child(
                        widgets::button("captcha-accepted", "Accepted", cx)
                            .disabled(self.reported || reporting)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.report(true, window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("captcha-rejected", "Rejected", cx)
                            .disabled(self.reported || reporting)
                            .tooltip("2Captcha refunds wrong solutions")
                            .on_click(
                                cx.listener(|view, _, window, cx| view.report(false, window, cx)),
                            ),
                    )
                    .when(self.reported, |el| el.child(widgets::label("Reported", cx))),
            )
    }
}

impl Render for CaptchaPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let profiles: Vec<SharedString> = if self.profiles.is_empty() {
            vec!["No running profile".into()]
        } else {
            self.profiles.iter().map(|p| p.clone().into()).collect()
        };
        let kinds: Vec<SharedString> = self.kinds().into_iter().map(SharedString::from).collect();
        let source = |i: usize, label: &'static str| {
            Radio::new(("captcha-source", i))
                .label(label)
                .checked(self.source == i)
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.source = i;
                    if i == 0 {
                        view.inject = false;
                    }
                    cx.notify();
                }))
        };
        let mode = |i: usize, label: &'static str| {
            Radio::new(("captcha-mode", i))
                .label(label)
                .checked(self.mode == i)
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.mode = i;
                    cx.notify();
                }))
        };
        let solving = self.solve_task.is_some();
        let balance = self.usage["meta"]["balance"].clone();
        v_flex()
            .id("captcha-panel")
            .size_full()
            .overflow_y_scroll()
            .p_3()
            .gap_3()
            .child(
                h_flex()
                    .gap_3()
                    .child(widgets::heading("Usage", cx))
                    .child(widgets::label(usage_line(&self.usage["meta"]), cx))
                    .when(!balance.is_null(), |el| {
                        el.child(widgets::label(format!("Balance {balance}"), cx))
                    })
                    .child(div().flex_1())
                    .child(
                        widgets::button("captcha-balance", "Balance", cx)
                            .ghost()
                            .loading(self.usage_task.is_some())
                            .disabled(self.no_key)
                            .tooltip("Ask 2Captcha for the account balance (1 request)")
                            .on_click(cx.listener(|view, _, window, cx| view.balance(window, cx))),
                    ),
            )
            .child(
                div()
                    .h(px(110.))
                    .child(grid::table(&self.usage_table, cx).accessibility_label("Captcha usage")),
            )
            .when(self.no_key, |el| {
                el.child(
                    h_flex()
                        .gap_2()
                        .p_2()
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.warning.alpha(0.5))
                        .child(div().flex_1().text_color(t.warning).child(
                            "2Captcha is not set up: set the API key in Settings › Mail & Captcha (saved in ~/.kage/config.toml), Identity › Secrets › 2captcha.api_key, or KAGE_2CAPTCHA_KEY. Detect works without it.",
                        ))
                        .child(
                            widgets::button("captcha-secrets", "Open Secrets", cx)
                                .primary()
                                .on_click(cx.listener(|_, _, _, cx| cx.emit(OpenSecrets))),
                        )
                        .child(
                            widgets::button("captcha-recheck", "Check again", cx)
                                .ghost()
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.refresh(window, cx)),
                                ),
                        ),
                )
            })
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(widgets::heading("Detect", cx))
            .child(
                h_flex()
                    .gap_3()
                    .child(source(0, "Exchange"))
                    .child(div().w(px(260.)).child(widgets::input(
                        &self.exchange,
                        "Captcha exchange",
                        cx,
                    )))
                    .child(source(1, "Browser profile"))
                    .child(widgets::choice_list(
                        "captcha-profile",
                        profiles,
                        self.profile,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.profile = i;
                            cx.notify();
                        },
                    ))
                    .child(
                        widgets::button("captcha-detect", "Detect", cx)
                            .loading(self.detect_task.is_some())
                            .disabled(self.detect_task.is_some())
                            .on_click(cx.listener(|view, _, window, cx| view.detect(window, cx))),
                    ),
            )
            .when(!self.page_url.is_empty(), |el| {
                el.child(widgets::prop("Page", self.page_url.clone(), cx))
            })
            .child(div().h(px(130.)).child(if self.widgets.is_empty() {
                widgets::empty(
                    "No widgets",
                    "Detect lists the captchas of a recorded page or a live profile.",
                    cx,
                )
                .child(
                    widgets::button("captcha-empty-detect", "Detect", cx)
                        .primary()
                        .disabled(self.detect_task.is_some())
                        .on_click(cx.listener(|view, _, window, cx| view.detect(window, cx))),
                )
                .into_any_element()
            } else {
                grid::table(&self.widget_table, cx)
                    .accessibility_label("Captcha widgets")
                    .into_any_element()
            }))
            .child(widgets::heading("Solve", cx))
            .child(
                h_flex()
                    .gap_3()
                    .child(mode(0, "Token (selected widget)"))
                    .child(
                        Checkbox::new("captcha-inject")
                            .label("Inject into the profile page")
                            .checked(self.inject)
                            .disabled(self.source != 1 || self.mode != 0)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.inject = *on;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                h_flex()
                    .gap_3()
                    .child(mode(1, "Image"))
                    .child(
                        widgets::button("captcha-image", "Image…", cx)
                            .ghost()
                            .disabled(self.mode != 1)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.pick_image(window, cx)),
                            ),
                    )
                    .child(widgets::label(
                        if self.image.is_some() {
                            "image loaded"
                        } else {
                            "no image"
                        },
                        cx,
                    ))
                    .when(!kinds.is_empty(), |el| {
                        el.child(widgets::choice_list(
                            "captcha-kind",
                            kinds,
                            self.kind,
                            cx,
                            |view: &mut Self, i, _, cx| {
                                view.kind = i;
                                cx.notify();
                            },
                        ))
                    })
                    .child(div().flex_1().child(widgets::input(
                        &self.comment,
                        "Image comment",
                        cx,
                    ))),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("captcha-solve", "Solve", cx)
                            .primary()
                            .loading(solving)
                            .disabled(solving || self.no_key)
                            .tooltip(
                                "Sends the task to 2Captcha (paid; counted against the daily cap)",
                            )
                            .on_click(cx.listener(|view, _, window, cx| view.solve(window, cx))),
                    )
                    .when(solving, |el| {
                        el.child(
                            widgets::button("captcha-cancel", "Cancel", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.solve_task = None;
                                    cx.notify();
                                })),
                        )
                    }),
            )
            .when_some(self.result.clone(), |el, r| {
                el.child(self.result_card(&r, cx))
            })
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn usage_and_solve_arguments() {
        let meta = json!({"today": 2, "cap": 50, "solved": 3, "failed": 1, "reports": 0});
        assert_eq!(
            usage_line(&meta),
            "Today 2/50 · solved 3 · failed 1 · reports 0"
        );
        let w = json!({"kind": "recaptcha", "sitekey": "test-key", "enterprise": false, "invisible": true, "action": ""});
        let a = token_args(&w, "http://a.test/cap.html", None, true);
        assert_eq!(a["type"], "recaptcha");
        assert_eq!(a["sitekey"], "test-key");
        assert_eq!(a["invisible"], true);
        assert!(
            a.get("action").is_none() && a.get("inject").is_none(),
            "{a}"
        );
        let a = token_args(&w, "u", Some("p1"), true);
        assert_eq!(a["profile"], "p1");
        assert_eq!(a["inject"], true);
    }
}

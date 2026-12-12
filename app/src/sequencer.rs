//! Sequencer: capture tokens live (a sequencer job) or paste them, then rate their randomness.

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputState},
        radio::Radio,
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    intruder::Personas,
    live::Job,
    message::Message,
    shared::{self, Handoff, ToolEvent},
    traffic, widgets,
};

const TABS: [&str; 2] = ["Live capture", "Manual load"];
const LOCATIONS: [&str; 3] = ["Cookie", "Form field", "Custom location"];

/// The cookie names a response sets.
fn set_cookie_names(msg: &Message) -> Vec<String> {
    let mut names: Vec<String> = msg
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split_once('=').map(|(n, _)| n.trim().to_owned()))
        .filter(|n| !n.is_empty())
        .collect();
    names.dedup();
    names
}

/// The regex that extracts a hidden form field's value.
fn form_regex(name: &str) -> String {
    format!(r#"name="{}"[^>]*value="([^"]*)""#, regex_escape(name))
}

fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub(super) struct SequencerView {
    tab: usize,
    requests: Vec<(String, String)>,
    table: Entity<TableState<Grid>>,
    selected: Option<usize>,
    location: usize,
    cookies: Vec<String>,
    cookie: usize,
    form_field: Entity<InputState>,
    custom: Entity<InputState>,
    count: Entity<InputState>,
    personas: Personas,
    /// The persona key the live capture sends as; "" = none.
    persona: String,
    tokens: Entity<EditorState>,
    job: Option<i64>,
    job_state: String,
    job_progress: (i64, i64),
    report: Option<Value>,
    task: Option<Task<()>>,
    cookie_task: Option<Task<()>>,
    file_task: Option<Task<()>>,
    job_check: Option<Task<()>>,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for SequencerView {}

impl SequencerView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[("#", 50.), ("Host", 200.), ("Request", 480.)]),
            window,
            cx,
        );
        let count = field("200", window, cx);
        fill(&count, "200", window, cx);
        let subscriptions =
            vec![
                cx.subscribe_in(&table, window, |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(row) = e
                        && let Some(key) = table.read(cx).delegate().key(*row)
                        && view.selected != Some(key)
                    {
                        view.selected = Some(key);
                        view.load_cookies(window, cx);
                    }
                }),
            ];
        Self {
            tab: 0,
            requests: Vec::new(),
            table,
            selected: None,
            location: 0,
            cookies: Vec::new(),
            cookie: 0,
            form_field: field("Field name", window, cx),
            custom: field("Regex with one capture group", window, cx),
            count,
            personas: Personas::default(),
            persona: String::new(),
            tokens: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(true)
                    .placeholder("One token per line")
            }),
            job: None,
            job_state: String::new(),
            job_progress: (0, 0),
            report: None,
            task: None,
            cookie_task: None,
            file_task: None,
            job_check: None,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    /// Initial loads once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas
            .load(|v: &mut Self| &mut v.personas, window, cx);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas = Personas::default();
        self.persona.clear();
        self.requests.clear();
        self.selected = None;
        self.cookies.clear();
        self.cookie = 0;
        self.job = None;
        self.job_state.clear();
        self.report = None;
        self.task = None;
        self.cookie_task = None;
        self.file_task = None;
        self.job_check = None;
        self.error = None;
        self.tokens.update(cx, |t, cx| t.set_value("", window, cx));
        self.update_table(cx);
    }

    pub(super) fn add(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        match handoff {
            Handoff::Exchange { id, url } => {
                self.requests.push((id, url));
                self.selected = Some(self.requests.len() - 1);
                self.tab = 0;
                self.update_table(cx);
                self.load_cookies(window, cx);
            }
            Handoff::WebSocket(_) | Handoff::Request { .. } | Handoff::RepeaterTab(_) => {}
            Handoff::Text(text) => {
                self.tab = 1;
                self.tokens
                    .update(cx, |t, cx| t.set_value(text, window, cx));
                cx.notify();
            }
        }
    }

    fn update_table(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .requests
            .iter()
            .enumerate()
            .map(|(i, (_, url))| {
                GridRow::new(
                    i,
                    [
                        (i + 1).to_string(),
                        traffic::host_of(url).to_owned(),
                        url.clone(),
                    ],
                )
            })
            .collect();
        let selected = self.selected;
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|key| t.delegate().index_of(key)) {
                Some(row) => t.set_selected_row(row, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    /// The Set-Cookie names of the selected request's response.
    fn load_cookies(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((id, _)) = self.selected.and_then(|i| self.requests.get(i)).cloned() else {
            return;
        };
        // Redaction cuts a Set-Cookie value to its first 6 characters, name included: the
        // names need the revealed head (an audited read).
        self.cookie_task = Some(shared::request(
            window,
            cx,
            true,
            "history.message",
            json!({"id": id, "part": "resp", "reveal": true}),
            |view: &mut Self, result: Result<Message, String>, _, _| {
                view.cookie_task = None;
                match result {
                    Ok(msg) => {
                        view.cookies = set_cookie_names(&msg);
                        view.cookie = 0;
                        if view.cookies.is_empty() && view.location == 0 {
                            view.location = 1;
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((id, _)) = self.selected.and_then(|i| self.requests.get(i)).cloned() else {
            self.error = Some("Select a request to capture tokens from.".into());
            cx.notify();
            return;
        };
        let count = match self.count.read(cx).value().trim().parse::<i64>() {
            Ok(n) if (1..=20_000).contains(&n) => n,
            _ => {
                self.error = Some("Count: enter 1 to 20000.".into());
                cx.notify();
                return;
            }
        };
        let mut args =
            json!({"kind": "sequencer", "from": id, "count": count, "label": "Sequencer"});
        Personas::arg(&mut args, &self.persona);
        match self.location {
            0 => match self.cookies.get(self.cookie) {
                Some(name) => args["cookie"] = json!(name),
                None => {
                    self.error =
                        Some("The response sets no cookie: pick another token location.".into());
                    cx.notify();
                    return;
                }
            },
            1 => {
                let name = self.form_field.read(cx).value().trim().to_owned();
                if name.is_empty() {
                    self.error = Some("Enter the form field name.".into());
                    cx.notify();
                    return;
                }
                args["regex"] = json!(form_regex(&name));
            }
            _ => {
                let regex = self.custom.read(cx).value().trim().to_owned();
                if regex.is_empty() {
                    self.error = Some("Enter a regex with one capture group.".into());
                    cx.notify();
                    return;
                }
                args["regex"] = json!(regex);
            }
        }
        self.error = None;
        self.report = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(v) => {
                        view.job = v["job"].as_str().and_then(shared::job_number);
                        view.job_state = "running".into();
                        view.job_progress = (0, v["planned"].as_i64().unwrap_or(0));
                        view.check_job(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Reads the capture job once: a job that ended before its id was known emits no later
    /// job list.
    fn check_job(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.job else { return };
        self.job_check = Some(shared::request(
            window,
            cx,
            false,
            "job.show",
            json!({"job": job.to_string()}),
            |view: &mut Self, result: Result<Job, String>, window, cx| {
                if let Ok(job) = result {
                    view.jobs(&[job], window, cx);
                }
            },
        ));
    }

    /// The job list changed: analyze the capture once its job ends.
    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.job.and_then(|id| jobs.iter().find(|j| j.id == id)) else {
            return;
        };
        let was_running = matches!(self.job_state.as_str(), "running" | "paused");
        self.job_state = job.state.clone();
        self.job_progress = (job.done, job.planned);
        if was_running && job.state != "running" && job.state != "paused" {
            if job.error.is_empty() {
                self.analyze(json!({"job": job.id.to_string()}), window, cx);
            } else {
                self.error = Some(job.error.clone());
            }
        }
        cx.notify();
    }

    fn analyze(&mut self, args: Value, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            false,
            "seq.analyze",
            args,
            |view: &mut Self, result: Result<Value, String>, _, _| {
                view.task = None;
                match result {
                    Ok(report) => view.report = Some(report),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn live(&self, cx: &Context<Self>) -> Div {
        let busy = self.task.is_some();
        let running = self.job_state == "running";
        let location = |i: usize| {
            Radio::new(("seq-location", i))
                .label(LOCATIONS[i])
                .checked(self.location == i)
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.location = i;
                    cx.notify();
                }))
        };
        let cookies: Vec<SharedString> = self.cookies.iter().map(|c| c.clone().into()).collect();
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading("Select live capture request", cx))
                    .child(div().flex_1())
                    .child(
                        widgets::button("seq-remove", "Remove", cx)
                            .ghost()
                            .disabled(self.selected.is_none())
                            .on_click(cx.listener(|view, _, _, cx| {
                                if let Some(i) = view.selected.take()
                                    && i < view.requests.len()
                                {
                                    view.requests.remove(i);
                                }
                                view.update_table(cx);
                            })),
                    )
                    .child(
                        widgets::button("seq-clear", "Clear", cx)
                            .ghost()
                            .disabled(self.requests.is_empty())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.requests.clear();
                                view.selected = None;
                                view.update_table(cx);
                            })),
                    ),
            )
            .child(
                div().h(px(160.)).flex_none().child(if self.requests.is_empty() {
                    widgets::empty(
                        "No requests",
                        "Send a request that returns a token here (right-click → Send to Sequencer).",
                        cx,
                    )
                    .into_any_element()
                } else {
                    grid::table(&self.table, cx)
                        .accessibility_label("Live capture requests")
                        .into_any_element()
                }),
            )
            .child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .child(widgets::heading("Token location within response", cx))
                    .child(
                        h_flex()
                            .gap_3()
                            .child(location(0))
                            .child(if cookies.is_empty() {
                                widgets::label("no Set-Cookie in the response", cx).into_any_element()
                            } else {
                                widgets::choice_list("seq-cookie", cookies, self.cookie, cx, |view: &mut Self, i, _, cx| {
                                    view.cookie = i;
                                    cx.notify();
                                })
                                .into_any_element()
                            }),
                    )
                    .child(
                        h_flex()
                            .gap_3()
                            .child(location(1))
                            .child(div().w(px(200.)).child(widgets::input(&self.form_field, "Form field name", cx))),
                    )
                    .child(
                        h_flex()
                            .gap_3()
                            .child(location(2))
                            .child(div().flex_1().child(widgets::input(&self.custom, "Custom location regex", cx))),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Tokens to capture", cx))
                            .child(div().w(px(80.)).child(widgets::input(&self.count, "Tokens to capture", cx)))
                            .child(self.personas.dropdown(
                                "seq-persona",
                                &self.persona,
                                |v: &mut Self| &mut v.personas,
                                cx,
                                |view: &mut Self, key, _, cx| {
                                    view.persona = key;
                                    cx.notify();
                                },
                            ))
                            .child(
                                widgets::button("seq-start", "Start live capture", cx)
                                    .primary()
                                    .disabled(busy || running || self.selected.is_none())
                                    .on_click(cx.listener(|view, _, window, cx| view.start(window, cx))),
                            )
                            .when_some(self.job, |el, job| {
                                el.child(widgets::label(
                                    format!(
                                        "job #{job} · {} · {} / {}",
                                        self.job_state, self.job_progress.0, self.job_progress.1
                                    ),
                                    cx,
                                ))
                            }),
                    ),
            )
    }

    fn manual(&self, cx: &Context<Self>) -> Div {
        let busy = self.task.is_some();
        v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading("Tokens", cx))
                    .child(div().flex_1())
                    .child(
                        widgets::button("seq-load", "Load…", cx).on_click(cx.listener(
                            |view, _, window, cx| {
                                view.file_task = Some(shared::pick_file(
                                    window,
                                    cx,
                                    |view: &mut Self, result, window, cx| match result {
                                        Ok(bytes) => {
                                            let text = String::from_utf8_lossy(&bytes).into_owned();
                                            view.tokens
                                                .update(cx, |t, cx| t.set_value(text, window, cx));
                                        }
                                        Err(e) => view.error = Some(e),
                                    },
                                ));
                            },
                        )),
                    )
                    .child(
                        widgets::button("seq-analyze", "Analyze now", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| {
                                let tokens = view.tokens.read(cx).value().to_string();
                                if tokens.trim().is_empty() {
                                    view.error = Some("Paste or load tokens first.".into());
                                    cx.notify();
                                    return;
                                }
                                view.analyze(json!({"tokens": tokens}), window, cx);
                            })),
                    ),
            )
            .child(
                div().flex_1().min_h_0().child(
                    Editor::new(&self.tokens)
                        .bordered(false)
                        .aria_label("Tokens")
                        .h(relative(1.)),
                ),
            )
    }

    fn report(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let Some(r) = &self.report else {
            return v_flex().size_full().child(widgets::empty(
                "No analysis yet",
                "Capture tokens live or paste a sample, then analyze it.",
                cx,
            ));
        };
        let num = |v: &Value| match v {
            Value::Number(n) => n
                .as_f64()
                .map(|f| {
                    if f.fract() == 0. {
                        format!("{f:.0}")
                    } else {
                        format!("{f:.2}")
                    }
                })
                .unwrap_or_default(),
            Value::Null => "—".into(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let fips = match &r["fips"] {
            Value::Null => "— (fewer than 20000 bits)".to_owned(),
            f => match f["pass"].as_bool() {
                Some(true) => "pass".into(),
                Some(false) => "fail".into(),
                None => f.to_string(),
            },
        };
        let warnings: Vec<String> = r["warnings"]
            .as_array()
            .map(|w| {
                w.iter()
                    .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let rows = [
            ("Rating", num(&r["rating"])),
            (
                "Effective entropy",
                format!("{} bits", num(&r["entropy_bits"])),
            ),
            ("Samples", num(&r["samples"])),
            ("Duplicates", num(&r["duplicates"])),
            ("Encoding", num(&r["encoding"])),
            (
                "Character-level entropy",
                format!("{} bits", num(&r["char_level"]["entropy_bits"])),
            ),
            ("FIPS 140-2", fips),
        ];
        let scroll = v_flex()
            .id("seq-report")
            .size_full()
            .overflow_y_scroll()
            .p_3()
            .gap_1()
            .child(widgets::heading("Summary", cx))
            .children(rows.into_iter().enumerate().map(|(i, (label, value))| {
                h_flex()
                    .h(m.row)
                    .px_2()
                    .when(i % 2 == 1, |el| el.bg(t.table_even))
                    .child(div().w(px(190.)).flex_none().child(label))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(t.mono_font_family.clone())
                            .child(value),
                    )
            }))
            .when(!warnings.is_empty(), |el| {
                el.child(div().mt_2().child(widgets::heading("Warnings", cx)))
                    .children(
                        warnings
                            .into_iter()
                            .map(|w| div().text_color(t.warning).child(w)),
                    )
            });
        v_flex().size_full().child(scroll)
    }
}

impl Render for SequencerView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let width = window.viewport_size().width;
        let labels: Vec<SharedString> = TABS.map(SharedString::from).into();
        let left = if self.tab == 0 {
            self.live(cx)
        } else {
            self.manual(cx)
        };
        widgets::island(cx)
            .child(h_flex().flex_none().px_2().py_1().child(widgets::tabs(
                "seq-tab",
                &labels,
                self.tab,
                true,
                cx,
                |view: &mut Self, i, _, cx| {
                    view.tab = i;
                    cx.notify();
                },
            )))
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("seq-split")
                        .child(resizable_panel().size(width * 0.55).child(left))
                        .child(
                            resizable_panel().child(
                                div()
                                    .size_full()
                                    .border_l_1()
                                    .border_color(t.border)
                                    .child(self.report(cx)),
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
    fn token_locations() {
        let msg = Message {
            headers: vec![
                ("Set-Cookie".into(), "sid=abc; Path=/".into()),
                ("set-cookie".into(), "csrf=1".into()),
                ("X-A".into(), "b=c".into()),
            ],
            ..Message::default()
        };
        assert_eq!(set_cookie_names(&msg), ["sid", "csrf"]);
        assert_eq!(
            form_regex("csrf.token"),
            r#"name="csrf\.token"[^>]*value="([^"]*)""#
        );
    }
}

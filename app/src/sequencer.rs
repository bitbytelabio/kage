//! Sequencer: capture tokens live (a sequencer job) or paste them, then rate their randomness.

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        chart::BarChart,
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
    widgets,
};

const TABS: [&str; 3] = ["Live capture", "Manual load", "From history"];
const LOCATIONS: [&str; 5] = [
    "Cookie",
    "Form field",
    "Header",
    "JSON pointer",
    "Custom location",
];
/// Pages of sequencer job rows read by Save tokens….
const ROWS_PAGE: i64 = 1000;

/// Which input tab produced [`SequencerView::report`], so Export → Tokens (.txt)… matches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReportSource {
    Job(i64),
    Manual,
    History,
}

/// Whether the Cookie dropdown (from Live capture's response) is active instead of the free-text
/// cookie name input.
fn use_cookie_dropdown(tab: usize, cookies: &[String]) -> bool {
    tab == 0 && !cookies.is_empty()
}

/// `job.rows` arguments for exporting raw captured sequencer tokens.
fn token_rows_args(job: i64, after: Option<i64>) -> Value {
    let mut args = json!({
        "job": job.to_string(),
        "sort": "n",
        "limit": ROWS_PAGE,
        "reveal": true,
    });
    if let Some(c) = after {
        args["after"] = json!(c);
    }
    args
}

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
    /// The cookie name when no selected response lists one (From history).
    cookie_name: Entity<InputState>,
    header: Entity<InputState>,
    pointer: Entity<InputState>,
    custom: Entity<InputState>,
    /// From history: host and how many recent exchanges.
    host: Entity<InputState>,
    limit: Entity<InputState>,
    control_task: Option<Task<()>>,
    save_task: Option<Task<()>>,
    count: Entity<InputState>,
    personas: Personas,
    /// The persona key the live capture sends as; "" = none.
    persona: String,
    tokens: Entity<EditorState>,
    job: Option<i64>,
    job_state: String,
    job_progress: (i64, i64),
    report: Option<Value>,
    report_source: Option<ReportSource>,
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
            cookie_name: field("Cookie name", window, cx),
            header: field("Header name", window, cx),
            pointer: field("/token", window, cx),
            custom: field("Regex with one capture group", window, cx),
            host: field("app.example", window, cx),
            limit: {
                let limit = field("200", window, cx);
                fill(&limit, "200", window, cx);
                limit
            },
            control_task: None,
            save_task: None,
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
            report_source: None,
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
        self.report_source = None;
        self.task = None;
        self.cookie_task = None;
        self.file_task = None;
        self.job_check = None;
        self.control_task = None;
        self.save_task = None;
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
            Handoff::WebSocket(_)
            | Handoff::Request { .. }
            | Handoff::RepeaterTab(_)
            | Handoff::Bytes(_) => {}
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
                        kage_query::url::host_of(url).to_owned(),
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

    /// The token location as `seq.analyze` / sequencer job arguments, or what is missing.
    fn extractor(&self, cx: &App) -> Result<serde_json::Map<String, Value>, String> {
        let text = |f: &Entity<InputState>| f.read(cx).value().trim().to_owned();
        let need = |v: String, msg: &str| {
            if v.is_empty() {
                Err(msg.to_owned())
            } else {
                Ok(v)
            }
        };
        let (key, value) = match self.location {
            0 => match self.cookies.get(self.cookie).filter(|_| self.tab == 0) {
                Some(name) => ("cookie", name.clone()),
                None => (
                    "cookie",
                    need(
                        text(&self.cookie_name),
                        if self.tab == 0 {
                            "The response sets no cookie: enter a cookie name or pick another token location."
                        } else {
                            "Enter a cookie name or pick another token location."
                        },
                    )?,
                ),
            },
            1 => (
                "regex",
                form_regex(&need(text(&self.form_field), "Enter the form field name.")?),
            ),
            2 => (
                "header",
                need(text(&self.header), "Enter the header name.")?,
            ),
            3 => (
                "pointer",
                need(text(&self.pointer), "Enter a JSON pointer like /token.")?,
            ),
            _ => (
                "regex",
                need(text(&self.custom), "Enter a regex with one capture group.")?,
            ),
        };
        let mut m = serde_json::Map::new();
        m.insert(key.to_owned(), json!(value));
        Ok(m)
    }

    /// From history: analyze the tokens of recent recorded responses of a host.
    fn analyze_history(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let host = self.host.read(cx).value().trim().to_owned();
        if host.is_empty() {
            self.error = Some("Enter the host whose responses carry the token.".into());
            cx.notify();
            return;
        }
        let limit = match self.limit.read(cx).value().trim().parse::<i64>() {
            Ok(n) if (2..=1000).contains(&n) => n,
            _ => {
                self.error = Some("Exchanges: enter 2 to 1000.".into());
                cx.notify();
                return;
            }
        };
        let mut args = match self.extractor(cx) {
            Ok(m) => m,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        args.insert("host".into(), json!(host));
        args.insert("limit".into(), json!(limit));
        self.analyze(Value::Object(args), ReportSource::History, window, cx);
    }

    /// Pause, resume or stop the capture job.
    fn control(&mut self, f: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.job else { return };
        self.control_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            json!({"job": job.to_string()}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.control_task = None;
                match result {
                    Ok(_) => view.check_job(window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Save report…: the last report as pretty JSON.
    fn save_report(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(report) = &self.report else { return };
        let text = serde_json::to_string_pretty(report).unwrap_or_default();
        self.save_task = Some(shared::save_as(
            window,
            cx,
            "sequencer-report.json",
            move |_| async move { Ok(text) },
            |view: &mut Self, result, _, _| {
                view.save_task = None;
                if let Err(e) = result {
                    view.error = Some(format!("Save report: {e}"));
                }
            },
        ));
    }

    /// Tokens (.txt): every token from the source that produced the current report, one per line.
    fn save_tokens(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let job = match self.report_source {
            Some(ReportSource::History) => {
                self.error = Some("From history analysis has no token list to export.".into());
                cx.notify();
                return;
            }
            Some(ReportSource::Manual) => {
                let text = self.tokens.read(cx).value().to_string();
                self.save_task = Some(shared::save_as(
                    window,
                    cx,
                    "sequencer-tokens.txt",
                    move |_| async move { Ok(text) },
                    |view: &mut Self, result, _, _| {
                        view.save_task = None;
                        if let Err(e) = result {
                            view.error = Some(format!("Save tokens: {e}"));
                        }
                    },
                ));
                return;
            }
            Some(ReportSource::Job(job)) => job,
            None => return,
        };
        self.save_task = Some(shared::save_as(
            window,
            cx,
            &format!("sequencer-{job}-tokens.txt"),
            move |mut api| async move {
                let mut out = String::new();
                let mut after: Option<i64> = None;
                loop {
                    let args = token_rows_args(job, after);
                    let page: Value = super::live::call(&mut api, false, "job.rows", args).await?;
                    let items = page["items"].as_array().cloned().unwrap_or_default();
                    for row in &items {
                        if let Some(t) = row["words"].as_str().filter(|t| !t.is_empty()) {
                            out.push_str(t);
                            out.push('\n');
                        }
                    }
                    match page["meta"]["next"].as_i64() {
                        Some(next) if !items.is_empty() => after = Some(next),
                        _ => return Ok(out),
                    }
                }
            },
            |view: &mut Self, result, _, _| {
                view.save_task = None;
                if let Err(e) = result {
                    view.error = Some(format!("Save tokens: {e}"));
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
        match self.extractor(cx) {
            Ok(m) => {
                if let Some(a) = args.as_object_mut() {
                    a.extend(m);
                }
            }
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        }
        self.error = None;
        self.report = None;
        self.report_source = None;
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
                self.analyze(
                    json!({"job": job.id.to_string()}),
                    ReportSource::Job(job.id),
                    window,
                    cx,
                );
            } else {
                self.error = Some(job.error.clone());
            }
        }
        cx.notify();
    }

    /// `seq.analyze` with `args` and every position (`full`).
    fn analyze(
        &mut self,
        mut args: Value,
        source: ReportSource,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        args["full"] = json!(true);
        // Without a job or pasted tokens, seq.analyze reads recorded traffic: a read-write call.
        let rw = matches!(source, ReportSource::History);
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            rw,
            "seq.analyze",
            args,
            move |view: &mut Self, result: Result<Value, String>, _, _| {
                view.task = None;
                match result {
                    Ok(report) => {
                        view.report = Some(report);
                        view.report_source = Some(source);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Token location within response: the radios and their inputs.
    fn locations(&self, cx: &Context<Self>) -> Div {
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
        let row = |i: usize, input: &Entity<InputState>, label: &'static str, w: Option<f32>| {
            h_flex().gap_3().child(location(i)).child(
                div()
                    .when_some(w, |d, w| d.w(px(w)))
                    .when(w.is_none(), |d| d.flex_1())
                    .child(widgets::input(input, label, cx)),
            )
        };
        v_flex()
            .gap_2()
            .child(widgets::heading("Token location within response", cx))
            .child(h_flex().gap_3().child(location(0)).child(
                if !use_cookie_dropdown(self.tab, &self.cookies) {
                    div()
                        .w(px(200.))
                        .child(widgets::input(&self.cookie_name, "Cookie name", cx))
                        .into_any_element()
                } else {
                    widgets::choice_list(
                        "seq-cookie",
                        cookies,
                        self.cookie,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.cookie = i;
                            cx.notify();
                        },
                    )
                    .into_any_element()
                },
            ))
            .child(row(1, &self.form_field, "Form field name", Some(200.)))
            .child(row(2, &self.header, "Response header name", Some(200.)))
            .child(row(3, &self.pointer, "JSON pointer", Some(200.)))
            .child(row(4, &self.custom, "Custom location regex", None))
    }

    fn live(&self, cx: &Context<Self>) -> Div {
        let busy = self.task.is_some();
        let running = self.job_state == "running";
        let paused = self.job_state == "paused";
        let controlling = self.control_task.is_some();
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
                                view.cookie_task = None;
                                view.cookies.clear();
                                view.cookie = 0;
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
                                view.cookie_task = None;
                                view.cookies.clear();
                                view.cookie = 0;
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
                    .child(self.locations(cx))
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
                    )
                    .when(running || paused, |el| {
                        el.child(
                            h_flex()
                                .gap_2()
                                .child(
                                    widgets::button("seq-pause", if paused { "Resume" } else { "Pause" }, cx)
                                        .disabled(controlling)
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.control(if paused { "job.resume" } else { "job.pause" }, window, cx)
                                        })),
                                )
                                .child(
                                    widgets::button("seq-stop", "Stop", cx)
                                        .ghost()
                                        .disabled(controlling)
                                        .on_click(cx.listener(|view, _, window, cx| view.control("job.cancel", window, cx))),
                                )
                                .child(
                                    widgets::button("seq-analyze-now", "Analyze now", cx)
                                        .disabled(busy)
                                        .tooltip("Analyze the tokens collected so far")
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            if let Some(job) = view.job {
                                                view.analyze(
                                                    json!({"job": job.to_string()}),
                                                    ReportSource::Job(job),
                                                    window,
                                                    cx,
                                                );
                                            }
                                        })),
                                ),
                        )
                    }),
            )
    }

    fn history(&self, cx: &Context<Self>) -> Div {
        let busy = self.task.is_some();
        v_flex()
            .size_full()
            .child(widgets::toolbar(cx).child(widgets::heading("Tokens of recorded responses", cx)))
            .child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Host", cx))
                            .child(
                                div()
                                    .w(px(220.))
                                    .child(widgets::input(&self.host, "Host", cx)),
                            )
                            .child(widgets::label("Recent exchanges", cx))
                            .child(div().w(px(80.)).child(widgets::input(
                                &self.limit,
                                "Recent exchanges",
                                cx,
                            ))),
                    )
                    .child(self.locations(cx))
                    .child(
                        h_flex().child(
                            widgets::button("seq-history", "Analyze history", cx)
                                .primary()
                                .disabled(busy)
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.analyze_history(window, cx)
                                })),
                        ),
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
                                    |view: &mut Self, result, window, cx| {
                                        view.file_task = None;
                                        match result {
                                            Ok(Some(bytes)) => {
                                                let text =
                                                    String::from_utf8_lossy(&bytes).into_owned();
                                                view.tokens.update(cx, |t, cx| {
                                                    t.set_value(text, window, cx)
                                                });
                                            }
                                            Ok(None) => {}
                                            Err(e) => view.error = Some(e),
                                        }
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
                                view.analyze(
                                    json!({"tokens": tokens}),
                                    ReportSource::Manual,
                                    window,
                                    cx,
                                );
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
        let lengths = &r["lengths"];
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
                "Lengths",
                format!(
                    "{}–{} ({} distinct)",
                    num(&lengths["min"]),
                    num(&lengths["max"]),
                    num(&lengths["distinct"])
                ),
            ),
            ("Alphabet size", num(&r["alphabet_size"])),
            ("Numeric pattern", numeric(&r["numeric"])),
            (
                "Character-level entropy",
                format!("{} bits", num(&r["char_level"]["entropy_bits"])),
            ),
            ("FIPS 140-2", fips),
        ];
        let chars = char_bars(r);
        let bits = bit_bars(r);
        let fips_rows = fips_rows(&r["fips"]);
        let (ok, bad) = (t.success, t.danger);
        let chart = |id: &'static str, title: String, data: Vec<Bar>| {
            v_flex()
                .gap_1()
                .mt_2()
                .child(widgets::heading(title, cx))
                .child(
                    div().h(px(150.)).w_full().child(
                        BarChart::new(data)
                            .id(id)
                            .band(|b: &Bar| b.0.clone())
                            .value(|b: &Bar| b.1)
                            .fill(move |b: &Bar, _, _, _| if b.2 { ok } else { bad })
                            .tooltip_title(|b: &Bar| {
                                SharedString::from(format!("position {}", b.0))
                            })
                            .tick_margin(8),
                    ),
                )
        };
        let scroll = v_flex()
            .id("seq-report")
            .size_full()
            .overflow_y_scroll()
            .p_3()
            .gap_1()
            .child(
                h_flex()
                    .child(widgets::heading("Summary", cx))
                    .child(div().flex_1())
                    .child({
                        use gpui::component::menu::{DropdownMenu, PopupMenuItem};
                        let (a, b) = (cx.weak_entity(), cx.weak_entity());
                        let tokens_disabled =
                            matches!(self.report_source, Some(ReportSource::History) | None);
                        widgets::button("seq-export", "Export", cx)
                            .ghost()
                            .dropdown_caret(true)
                            .disabled(self.save_task.is_some())
                            .dropdown_menu(move |menu, _, _| {
                                let (a, b) = (a.clone(), b.clone());
                                menu.item(
                                    PopupMenuItem::new("Tokens (.txt)…")
                                        .disabled(tokens_disabled)
                                        .on_click(move |_, window, cx| {
                                            let _ = a.update(cx, |v, cx| v.save_tokens(window, cx));
                                        }),
                                )
                                .item(
                                    PopupMenuItem::new("Analysis (.json)…").on_click(
                                        move |_, window, cx| {
                                            let _ = b.update(cx, |v, cx| v.save_report(window, cx));
                                        },
                                    ),
                                )
                            })
                    }),
            )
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
            .when(!chars.is_empty(), |el| {
                el.child(chart(
                    "seq-char-chart",
                    "Character entropy per position (bits)".into(),
                    chars,
                ))
            })
            .when(!bits.is_empty(), |el| {
                el.child(chart(
                    "seq-bit-chart",
                    "Bit count test per bit position (p-value)".into(),
                    bits,
                ))
            })
            .when(!fips_rows.is_empty(), |el| {
                el.child(div().mt_2().child(widgets::heading("FIPS 140-2 tests", cx)))
                    .child(
                        h_flex()
                            .h(m.row)
                            .px_2()
                            .text_color(t.muted_foreground)
                            .children(
                                ["Test", "Passed", "First block statistic"]
                                    .map(|h| div().flex_1().child(h)),
                            ),
                    )
                    .children(fips_rows.into_iter().enumerate().map(
                        |(i, [name, passed, first, pass])| {
                            h_flex()
                                .h(m.row)
                                .px_2()
                                .when(i % 2 == 1, |el| el.bg(t.table_even))
                                .child(div().flex_1().child(name))
                                .child(
                                    div()
                                        .flex_1()
                                        .text_color(if pass == "1" { t.success } else { t.danger })
                                        .child(passed),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .font_family(t.mono_font_family.clone())
                                        .child(first),
                                )
                        },
                    ))
            })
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

/// One chart bar: position label, value, passed.
type Bar = (String, f64, bool);

/// `char_level.detail`: entropy bits per position, in position order.
fn char_bars(r: &Value) -> Vec<Bar> {
    let mut bars: Vec<(u64, Bar)> = r["char_level"]["detail"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let pos = p["pos"].as_u64().unwrap_or(0);
            (
                pos,
                (
                    pos.to_string(),
                    p["entropy_bits"].as_f64().unwrap_or(0.),
                    p["pass"].as_bool().unwrap_or(false),
                ),
            )
        })
        .collect();
    bars.sort_by_key(|(pos, _)| *pos);
    bars.into_iter().map(|(_, b)| b).collect()
}

/// `bit_level.all` (else `failing`): the count test's p-value per bit; a bit passes at 1 %.
fn bit_bars(r: &Value) -> Vec<Bar> {
    let bl = &r["bit_level"];
    let list = bl["all"].as_array().or_else(|| bl["failing"].as_array());
    list.into_iter()
        .flatten()
        .map(|p| {
            let pc = p["p_count"].as_f64().unwrap_or(0.);
            let pt = p["p_transitions"].as_f64().unwrap_or(0.);
            (
                p["pos"].as_u64().unwrap_or(0).to_string(),
                pc,
                pc >= 0.01 && pt >= 0.01,
            )
        })
        .collect()
}

/// FIPS 140-2 rows: name, `passed/blocks`, first block statistic, "1" when every block passed.
fn fips_rows(f: &Value) -> Vec<[String; 4]> {
    if f.is_null() {
        return Vec::new();
    }
    [
        ("Monobit", "monobit"),
        ("Poker", "poker"),
        ("Runs", "runs"),
        ("Long run", "long_run"),
    ]
    .into_iter()
    .map(|(name, key)| {
        let t = &f[key];
        let (passed, blocks) = (
            t["passed"].as_u64().unwrap_or(0),
            t["blocks"].as_u64().unwrap_or(0),
        );
        [
            name.to_owned(),
            format!("{passed}/{blocks}"),
            t["first"]
                .as_f64()
                .map_or_else(|| "—".into(), |x| format!("{x:.2}")),
            if blocks > 0 && passed == blocks {
                "1"
            } else {
                "0"
            }
            .to_owned(),
        ]
    })
    .collect()
}

/// The numeric pattern of the tokens: increasing, constant step, or none.
fn numeric(v: &Value) -> String {
    if v.is_null() {
        return "—".into();
    }
    let mut parts = Vec::new();
    if v["increasing"].as_bool() == Some(true) {
        parts.push("increasing".to_owned());
    }
    if let Some(d) = v["constant_delta"].as_i64() {
        parts.push(format!("constant step {d}"));
    }
    if parts.is_empty() {
        "numeric, no pattern".into()
    } else {
        parts.join(" · ")
    }
}

impl Render for SequencerView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let width = window.viewport_size().width;
        let labels: Vec<SharedString> = TABS.map(SharedString::from).into();
        let left = match self.tab {
            0 => self.live(cx),
            1 => self.manual(cx),
            _ => self.history(cx),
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
        let r = json!({
            "char_level": {"detail": [{"pos": 1, "entropy_bits": 3.5, "pass": false}, {"pos": 0, "entropy_bits": 4.0, "pass": true}]},
            "bit_level": {"failing": [{"pos": 3, "p_count": 0.0, "p_transitions": 0.5}],
                          "all": [{"pos": 0, "p_count": 0.5, "p_transitions": 0.5}, {"pos": 3, "p_count": 0.0, "p_transitions": 0.5}]},
            "fips": {"monobit": {"passed": 2, "blocks": 2, "first": 9999.0}, "poker": {"passed": 1, "blocks": 2, "first": 2.16}}
        });
        assert_eq!(
            char_bars(&r),
            [("0".into(), 4.0, true), ("1".into(), 3.5, false)]
        );
        assert_eq!(bit_bars(&r).len(), 2, "every bit when listed");
        assert!(!bit_bars(&r)[1].2);
        let f = fips_rows(&r["fips"]);
        assert_eq!(f[0][1], "2/2");
        assert_eq!(f[0][3], "1");
        assert_eq!(f[1][3], "0");
        assert_eq!(
            numeric(&json!({"increasing": true, "constant_delta": 1})),
            "increasing · constant step 1"
        );
        assert_eq!(
            form_regex("csrf.token"),
            r#"name="csrf\.token"[^>]*value="([^"]*)""#
        );
    }

    #[test]
    fn token_export_and_cookie_dropdown_scope() {
        let first = token_rows_args(7, None);
        assert_eq!(
            first,
            json!({"job": "7", "sort": "n", "limit": ROWS_PAGE, "reveal": true})
        );
        let next = token_rows_args(7, Some(100));
        assert_eq!(next["after"], 100);
        assert_eq!(next["reveal"], true);

        let cookies = vec!["sid".to_owned()];
        assert!(use_cookie_dropdown(0, &cookies));
        assert!(!use_cookie_dropdown(0, &[]));
        assert!(!use_cookie_dropdown(1, &cookies));
        assert!(!use_cookie_dropdown(2, &cookies));
    }
}

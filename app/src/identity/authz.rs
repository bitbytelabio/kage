//! Authz: authorization matrix jobs. Each exchange is replayed as every chosen identity and
//! compared with its owner's response.

use std::collections::{BTreeSet, HashMap};

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::InputState,
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::super::{
    comparer::{DiffView, diff_lines, diff_view},
    field, fill,
    grid::{self, Grid, GridRow},
    live::Job,
    preferences::Tool,
    shared::{self, Debounce, Handoff, JobRow, JobRows, ToolEvent},
    widgets,
};
use super::{csv, group, names, side};

const TARGETS: [&str; 2] = ["Recent exchanges of a host", "Exchange ids"];

/// How a verdict colors its row.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Tone {
    /// Another identity (or nobody) read the owner's data.
    Bypass,
    /// Everyone reads it, credentials or not.
    Public,
    Denied,
}

fn verdict_tone(verdict: &str) -> Option<Tone> {
    match verdict {
        "same" | "unauth-same" => Some(Tone::Bypass),
        "public" => Some(Tone::Public),
        "denied" => Some(Tone::Denied),
        _ => None,
    }
}

/// Parses a positive, finite requests-per-second value.
fn parse_rps(text: &str) -> Option<f64> {
    text.trim()
        .parse::<f64>()
        .ok()
        .filter(|r| r.is_finite() && *r > 0.0)
}

/// An authz row's string field from `extra`.
fn extra_str<'row>(row: &'row JobRow, key: &str) -> &'row str {
    row.extra[key].as_str().unwrap_or_default()
}

/// Rows one `job.rows` page brings.
const ROWS_PAGE: i64 = 5000;

/// A job's rows as a matrix: owners and identities (first-seen order) and the row of each
/// (owner, identity) cell.
struct Matrix {
    owners: Vec<String>,
    identities: Vec<String>,
    cells: HashMap<(usize, usize), usize>,
}

fn matrix(rows: &[JobRow]) -> Matrix {
    let (mut owners, mut identities): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut cells = HashMap::new();
    let index = |list: &mut Vec<String>, v: &str| match list.iter().position(|x| x == v) {
        Some(i) => i,
        None => {
            list.push(v.to_owned());
            list.len() - 1
        }
    };
    for (i, r) in rows.iter().enumerate() {
        let o = index(&mut owners, extra_str(r, "owner"));
        let id = index(&mut identities, extra_str(r, "identity"));
        cells.insert((o, id), i);
    }
    Matrix {
        owners,
        identities,
        cells,
    }
}

/// Which exchange of a row to open.
#[derive(Clone, Copy)]
enum Open {
    Probe,
    Owner,
}

pub(in crate::desktop) struct AuthzPanel {
    personas: Vec<String>,
    checked: BTreeSet<String>,
    /// Vault accounts (their linked persona) to test as.
    accounts: Vec<String>,
    checked_accounts: BTreeSet<String>,
    /// The `job.rows` cursor (last row number) of the next page, when there is one.
    next_after: Option<i64>,
    /// Matrix view instead of the row list.
    matrix: bool,
    /// The owner-vs-probe diff of the clicked matrix cell.
    diff: Option<DiffView>,
    diff_task: Option<Task<()>>,
    /// The running `authz_live` job, when Live is on.
    live_job: Option<i64>,
    live_task: Option<Task<()>>,
    /// Live: the methods replayed, a kage-query filter, and whether static files are too.
    live_methods: Entity<InputState>,
    live_q: Entity<InputState>,
    include_static: bool,
    include_none: bool,
    /// An index into `TARGETS`.
    mode: usize,
    host: Entity<InputState>,
    limit: Entity<InputState>,
    ids: Entity<InputState>,
    rps: Entity<InputState>,
    /// The authz jobs, newest first.
    jobs: Vec<Job>,
    job: Option<i64>,
    rows: Vec<JobRow>,
    table: Entity<TableState<Grid>>,
    /// The selected row (index into `rows`).
    selected: Option<usize>,
    list_task: Option<Task<()>>,
    start_task: Option<Task<()>>,
    rows_task: Option<Task<()>>,
    job_check: Option<Task<()>>,
    control_task: Option<Task<()>>,
    /// Reads an exchange for "Send to Repeater"; apart from `control_task` so Cancel stays
    /// usable.
    open_task: Option<Task<()>>,
    error: Option<String>,
    list_error: Option<String>,
    /// Reloads the rows while the job runs.
    debounce: Debounce,
    /// Reloads the personas.
    list_debounce: Debounce,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for AuthzPanel {}

impl AuthzPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Owner exchange", 140.),
                ("Identity", 120.),
                ("Verdict", 110.),
                ("Status", 70.),
                ("Similarity", 90.),
                ("Probe", 140.),
                ("Error", 200.),
            ]),
            window,
            cx,
        );
        let limit = field("100", window, cx);
        fill(&limit, "100", window, cx);
        let subscriptions =
            vec![
                cx.subscribe_in(&table, window, |view, table, e: &TableEvent, _, cx| {
                    if let TableEvent::SelectRow(ix) = e {
                        view.selected = table.read(cx).delegate().key(*ix);
                        cx.notify();
                    }
                }),
            ];
        Self {
            personas: Vec::new(),
            checked: BTreeSet::new(),
            accounts: Vec::new(),
            checked_accounts: BTreeSet::new(),
            next_after: None,
            matrix: false,
            diff: None,
            diff_task: None,
            live_job: None,
            live_task: None,
            live_methods: field("GET, POST, PUT, PATCH, DELETE", window, cx),
            live_q: field("Filter, e.g. path:/api status:2xx", window, cx),
            include_static: false,
            include_none: true,
            mode: 0,
            host: field("t.com", window, cx),
            limit,
            ids: field("e1, e2, …", window, cx),
            rps: field("Default: the project's rate", window, cx),
            jobs: Vec::new(),
            job: None,
            rows: Vec::new(),
            table,
            selected: None,
            list_task: None,
            start_task: None,
            rows_task: None,
            job_check: None,
            control_task: None,
            open_task: None,
            error: None,
            list_error: None,
            debounce: Debounce::default(),
            list_debounce: Debounce::default(),
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load_personas(window, cx);
    }

    /// The personas may have changed.
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.load_personas(window, cx)
            });
    }

    /// "Send to Authz": targets exchange ids and adds `id` unless it is listed.
    pub(super) fn add_exchange(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.mode = 1;
        let mut ids = csv(&self.ids.read(cx).value());
        if !ids.contains(&id) {
            ids.push(id);
        }
        fill(&self.ids, ids.join(", "), window, cx);
        cx.notify();
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas.clear();
        self.checked.clear();
        self.accounts.clear();
        self.checked_accounts.clear();
        self.next_after = None;
        self.matrix = false;
        self.diff = None;
        self.diff_task = None;
        self.live_job = None;
        self.live_task = None;
        self.include_static = false;
        self.include_none = true;
        self.mode = 0;
        self.jobs.clear();
        self.job = None;
        self.rows.clear();
        self.selected = None;
        self.list_task = None;
        self.start_task = None;
        self.rows_task = None;
        self.job_check = None;
        self.control_task = None;
        self.open_task = None;
        self.error = None;
        self.list_error = None;
        self.debounce.cancel();
        self.list_debounce.cancel();
        for f in [
            &self.host,
            &self.ids,
            &self.rps,
            &self.live_methods,
            &self.live_q,
        ] {
            fill(f, "", window, cx);
        }
        fill(&self.limit, "100", window, cx);
        self.update_table(cx);
    }

    fn load_personas(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                Ok((
                    names(&mut api, "persona.ls", "key").await?,
                    names(&mut api, "account.ls", "name").await?,
                ))
            },
            |view: &mut Self, result: Result<(Vec<String>, Vec<String>), String>, _, cx| {
                view.list_task = None;
                match result {
                    Ok((personas, accounts)) => {
                        view.list_error = None;
                        view.checked.retain(|p| personas.contains(p));
                        view.personas = personas;
                        view.checked_accounts.retain(|a| accounts.contains(a));
                        view.accounts = accounts;
                    }
                    Err(e) => view.list_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    /// The job list changed (progress, state).
    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        let mine: Vec<Job> = jobs
            .iter()
            .filter(|j| j.kind == "authz" || j.kind == "authz_live")
            .cloned()
            .collect();
        // A live job running (this session's or one from before a reconnect) keeps Live on.
        self.live_job = mine
            .iter()
            .find(|j| j.kind == "authz_live" && j.state == "running")
            .map(|j| j.id);
        self.apply_jobs(mine, window, cx);
    }

    /// Replaces the authz jobs; the selected job's rows reload when it moved.
    fn apply_jobs(&mut self, mut mine: Vec<Job>, window: &mut Window, cx: &mut Context<Self>) {
        mine.sort_by_key(|j| std::cmp::Reverse(j.id));
        let changed = self.job.is_some_and(|id| {
            let old = self.jobs.iter().find(|j| j.id == id);
            let new = mine.iter().find(|j| j.id == id);
            old != new
        });
        self.jobs = mine;
        if changed {
            self.debounce
                .schedule(window, cx, 1000, |view: &mut Self, window, cx| {
                    // Past the first page, a tick appends the new rows instead of dropping the
                    // pages already loaded.
                    if view.rows.len() as i64 > ROWS_PAGE {
                        let last = view.rows.last().map(|r| r.n);
                        view.fetch_rows(last, window, cx)
                    } else {
                        view.load_rows(window, cx)
                    }
                });
        }
        // Shows the newest matrix rather than an empty state.
        if self.job.is_none()
            && let Some(id) = self.jobs.first().map(|j| j.id)
        {
            self.select_job(id, window, cx);
        }
        cx.notify();
    }

    /// Reads job `id` once: a job that ended before its id was known emits no later job
    /// list.
    fn check_job(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.job_check = Some(shared::request(
            window,
            cx,
            false,
            "job.show",
            json!({"job": id.to_string()}),
            |view: &mut Self, result: Result<Job, String>, window, cx| {
                view.job_check = None;
                if let Ok(job) = result {
                    let mut all = view.jobs.clone();
                    match all.iter_mut().find(|j| j.id == job.id) {
                        Some(j) => *j = job,
                        None => all.push(job),
                    }
                    view.apply_jobs(all, window, cx);
                }
            },
        ));
    }

    fn selected_job(&self) -> Option<&Job> {
        let id = self.job?;
        self.jobs.iter().find(|j| j.id == id)
    }

    fn select_job(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.job = Some(id);
        self.rows.clear();
        self.selected = None;
        self.next_after = None;
        self.diff = None;
        self.diff_task = None;
        self.update_table(cx);
        self.load_rows(window, cx);
    }

    /// The first page of the job's rows again.
    fn load_rows(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.fetch_rows(None, window, cx);
    }

    /// A page of rows after row `after` (`None`: the first page, replacing the rows).
    fn fetch_rows(&mut self, after: Option<i64>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.job else { return };
        let mut args = json!({"job": job.to_string(), "sort": "n", "limit": ROWS_PAGE});
        if let Some(a) = after {
            args["after"] = json!(a);
        }
        self.rows_task = Some(shared::request(
            window,
            cx,
            false,
            "job.rows",
            args,
            move |view: &mut Self, result: Result<JobRows, String>, _, cx| {
                view.rows_task = None;
                if view.job != Some(job) {
                    return;
                }
                match result {
                    Ok(rows) => {
                        let full = rows.items.len() as i64 >= ROWS_PAGE;
                        if after.is_none() {
                            view.rows = rows.items;
                        } else {
                            view.rows.extend(rows.items);
                        }
                        view.next_after = full.then(|| view.rows.last().map(|r| r.n)).flatten();
                        view.update_table(cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// The clicked matrix cell's probe against its owner's response.
    fn cell_diff(&mut self, row: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.selected = Some(row);
        self.diff = None;
        self.diff_task = None;
        let job = self.job;
        let Some(r) = self.rows.get(row) else {
            cx.notify();
            return;
        };
        let (owner, x) = (extra_str(r, "owner").to_owned(), r.x.clone());
        if owner.is_empty() || x.is_empty() {
            cx.notify();
            return;
        }
        self.diff_task = Some(shared::request(
            window,
            cx,
            false,
            "diff",
            json!({"a": owner, "b": x, "side": "res", "text_diff": "line", "context": 3}),
            move |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.diff_task = None;
                if view.job != job || view.selected != Some(row) {
                    return;
                }
                match result {
                    Ok(v) => view.diff = Some(diff_view(&v)),
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Live on: an `authz_live` job replays new exchanges as the chosen identities; off: it
    /// is cancelled.
    fn toggle_live(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.live_task.is_some() {
            return;
        }
        if !on {
            let Some(id) = self.live_job else { return };
            self.live_task = Some(shared::request(
                window,
                cx,
                true,
                "job.cancel",
                json!({"job": id.to_string()}),
                move |view: &mut Self, result: Result<Value, String>, window, cx| {
                    view.live_task = None;
                    match result {
                        Ok(_) => {
                            view.live_job = None;
                            view.check_job(id, window, cx);
                        }
                        Err(e) => view.error = Some(e),
                    }
                    cx.notify();
                },
            ));
            return;
        }
        let mut args = match self.identity_args() {
            Ok(a) => a,
            Err(e) => return self.fail(e, cx),
        };
        args["kind"] = json!("authz_live");
        let host = self.host.read(cx).value().trim().to_owned();
        if !host.is_empty() {
            args["host"] = json!(host);
        }
        let methods = csv(&self.live_methods.read(cx).value());
        if !methods.is_empty() {
            args["methods"] = json!(methods);
        }
        let q = self.live_q.read(cx).value().trim().to_owned();
        if !q.is_empty() {
            args["q"] = json!(q);
        }
        if self.include_static {
            args["include_static"] = json!(true);
        }
        args["label"] = json!(format!(
            "authz live: {}",
            if host.is_empty() { "all hosts" } else { &host }
        ));
        self.live_task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.live_task = None;
                match result {
                    Ok(v) => {
                        if let Some(id) = v["job"].as_str().and_then(shared::job_number) {
                            view.live_job = Some(id);
                            view.select_job(id, window, cx);
                            view.check_job(id, window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// The chosen personas and accounts, and whether to skip the unauthenticated column.
    fn identity_args(&self) -> Result<Value, String> {
        let personas: Vec<&String> = self
            .personas
            .iter()
            .filter(|p| self.checked.contains(*p))
            .collect();
        let accounts: Vec<&String> = self
            .accounts
            .iter()
            .filter(|a| self.checked_accounts.contains(*a))
            .collect();
        if personas.is_empty() && accounts.is_empty() {
            return Err("Check at least one persona or account.".to_owned());
        }
        let mut args = json!({"no_unauth": !self.include_none});
        if !personas.is_empty() {
            args["personas"] = json!(personas);
        }
        if !accounts.is_empty() {
            args["accounts"] = json!(accounts);
        }
        Ok(args)
    }

    fn update_table(&mut self, cx: &mut Context<Self>) {
        let t = cx.theme();
        let rows: Vec<GridRow> = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let similarity = r.extra["similarity"]
                    .as_f64()
                    .map(|s| format!("{s:.2}"))
                    .unwrap_or_default();
                let tone = verdict_tone(&r.label).map(|tone| match tone {
                    Tone::Bypass => t.danger,
                    Tone::Public => t.warning,
                    Tone::Denied => t.success,
                });
                GridRow::new(
                    i,
                    [
                        r.n.to_string(),
                        extra_str(r, "owner").to_owned(),
                        extra_str(r, "identity").to_owned(),
                        r.label.clone(),
                        if r.status == 0 {
                            String::new()
                        } else {
                            r.status.to_string()
                        },
                        similarity,
                        r.x.clone(),
                        r.error.clone(),
                    ],
                )
                .tone(tone)
            })
            .collect();
        if self.selected.is_some_and(|k| k >= self.rows.len()) {
            self.selected = None;
        }
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            cx.notify();
        });
        cx.notify();
    }

    fn fail(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.error = Some(message.into());
        cx.notify();
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.start_task.is_some() {
            return;
        }
        let mut args = match self.identity_args() {
            Ok(a) => a,
            Err(e) => return self.fail(e, cx),
        };
        args["kind"] = json!("authz");
        let value = |f: &Entity<InputState>| f.read(cx).value().trim().to_owned();
        let label = if self.mode == 0 {
            let host = value(&self.host);
            if host.is_empty() {
                return self.fail("Enter the host whose recent exchanges to replay.", cx);
            }
            let Some(limit) = value(&self.limit)
                .parse::<i64>()
                .ok()
                .filter(|n| (1..=1000).contains(n))
            else {
                return self.fail("Limit is a number from 1 to 1000.", cx);
            };
            args["host"] = json!(host);
            args["limit"] = json!(limit);
            format!("authz: {host}")
        } else {
            let ids = csv(&value(&self.ids));
            let Some(first) = ids.first() else {
                return self.fail("Enter exchange ids, comma-separated.", cx);
            };
            let label = format!("authz: {first}{}", if ids.len() > 1 { " …" } else { "" });
            args["from"] = json!(ids.join(","));
            label
        };
        let rps = value(&self.rps);
        if !rps.is_empty() {
            match parse_rps(&rps) {
                Some(r) => args["rps"] = json!(r),
                None => return self.fail("Rate is a number of requests per second above 0.", cx),
            }
        }
        args["label"] = json!(label);
        self.error = None;
        self.start_task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.start_task = None;
                match result {
                    Ok(v) => {
                        if let Some(id) = v["job"].as_str().and_then(shared::job_number) {
                            view.select_job(id, window, cx);
                            view.check_job(id, window, cx);
                        }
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

    fn cancel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.job else { return };
        self.control_task = Some(shared::request(
            window,
            cx,
            true,
            "job.cancel",
            json!({"job": id.to_string()}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.control_task = None;
                match result {
                    Ok(_) => view.check_job(id, window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// Sends the selected row's probe or owner exchange to the Repeater.
    fn open(&mut self, which: Open, window: &mut Window, cx: &mut Context<Self>) {
        let Some(row) = self.selected.and_then(|k| self.rows.get(k)) else {
            return;
        };
        let id = match which {
            Open::Probe => row.x.clone(),
            Open::Owner => extra_str(row, "owner").to_owned(),
        };
        if id.is_empty() {
            return;
        }
        self.open_task = Some(shared::request(
            window,
            cx,
            false,
            "history.get",
            json!({"id": id}),
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.open_task = None;
                match result {
                    Ok(ex) => {
                        let id = ex["id"].as_str().unwrap_or_default().to_owned();
                        let url = ex["url"].as_str().unwrap_or_default().to_owned();
                        cx.emit(ToolEvent::SendTo(
                            Tool::Repeater,
                            Handoff::Exchange { id, url },
                        ));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    // MARK: Rendering

    fn toolbar(&self, cx: &Context<Self>) -> Div {
        let running = self.selected_job().is_some_and(|j| j.state == "running");
        let mut options: Vec<SharedString> = self
            .jobs
            .iter()
            .map(|j| format!("#{} {} · {}", j.id, j.label, j.state).into())
            .collect();
        let mut current = self
            .job
            .and_then(|id| self.jobs.iter().position(|j| j.id == id));
        if current.is_none()
            && let Some(id) = self.job
        {
            options.push(format!("#{id}").into());
            current = Some(options.len() - 1);
        }
        let bypass = self
            .rows
            .iter()
            .filter(|r| verdict_tone(&r.label) == Some(Tone::Bypass))
            .count();
        let ids: Vec<i64> = self.jobs.iter().map(|j| j.id).collect();
        widgets::toolbar(cx)
            .when(!options.is_empty(), |el| {
                el.child(widgets::label("Job", cx))
                    .child(widgets::choice_list(
                        "authz-job",
                        options,
                        current.unwrap_or(0),
                        cx,
                        move |view: &mut Self, i, window, cx| {
                            if let Some(&id) = ids.get(i)
                                && view.job != Some(id)
                            {
                                view.select_job(id, window, cx);
                            }
                        },
                    ))
                    .child(
                        widgets::button("authz-cancel", "Cancel", cx)
                            .icon(IconName::Square)
                            .disabled(!running || self.control_task.is_some())
                            .on_click(cx.listener(|view, _, window, cx| view.cancel(window, cx))),
                    )
            })
            .child(
                widgets::toggle("authz-matrix", self.matrix, cx)
                    .label("Matrix")
                    .tooltip("Owners by identity, one verdict per cell")
                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                        view.matrix = *on;
                        cx.notify();
                    })),
            )
            .child(
                widgets::toggle("authz-live", self.live_job.is_some(), cx)
                    .label("Live")
                    .disabled(self.live_task.is_some())
                    .tooltip("Replay new matching exchanges as the chosen identities while on")
                    .on_click(
                        cx.listener(|view, on: &bool, window, cx| {
                            view.toggle_live(*on, window, cx)
                        }),
                    ),
            )
            .child(div().flex_1())
            .when(self.next_after.is_some(), |el| {
                el.child(
                    widgets::button("authz-more", "Load more", cx)
                        .ghost()
                        .disabled(self.rows_task.is_some())
                        .on_click(cx.listener(|view, _, window, cx| {
                            let after = view.next_after;
                            view.fetch_rows(after, window, cx)
                        })),
                )
            })
            .when(self.job.is_some(), |el| {
                el.child(widgets::label(
                    format!("{} probes · {bypass} possible bypasses", self.rows.len()),
                    cx,
                ))
            })
    }

    /// Owners down, identities across; each cell the verdict, coloured by its tone.
    fn matrix_view(&self, cx: &Context<Self>) -> AnyElement {
        let t = cx.theme();
        let Matrix {
            owners,
            identities,
            cells,
        } = matrix(&self.rows);
        let cell_w = px(110.);
        let header = h_flex()
            .gap_1()
            .child(
                div()
                    .w(px(160.))
                    .flex_none()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Owner"),
            )
            .children(identities.iter().map(|i| {
                div()
                    .w(cell_w)
                    .flex_none()
                    .truncate()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(i.clone())
            }));
        let body = owners.iter().enumerate().map(|(o, owner)| {
            h_flex()
                .gap_1()
                .child(
                    div()
                        .w(px(160.))
                        .flex_none()
                        .truncate()
                        .child(owner.clone()),
                )
                .children((0..identities.len()).map(|id| match cells.get(&(o, id)) {
                    Some(&row) => {
                        let r = &self.rows[row];
                        let color = match verdict_tone(&r.label) {
                            Some(Tone::Bypass) => t.danger,
                            Some(Tone::Public) => t.warning,
                            Some(Tone::Denied) => t.success,
                            None => t.muted_foreground,
                        };
                        let active = self.selected == Some(row);
                        div()
                            .id(("authz-cell", row))
                            .w(cell_w)
                            .flex_none()
                            .px_1()
                            .rounded(px(4.))
                            .cursor_pointer()
                            .bg(color.alpha(if active { 0.35 } else { 0.15 }))
                            .text_color(color)
                            .child(r.label.clone())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.cell_diff(row, window, cx)
                            }))
                            .into_any_element()
                    }
                    None => div().w(cell_w).flex_none().into_any_element(),
                }))
        });
        v_flex()
            .size_full()
            .child(
                div()
                    .id("authz-matrix-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_scroll()
                    .p_2()
                    .child(v_flex().gap_1().child(header).children(body)),
            )
            .when_some(self.diff.as_ref(), |el, d| {
                el.child(
                    v_flex()
                        .h(px(240.))
                        .flex_none()
                        .border_t_1()
                        .border_color(t.border)
                        .child(
                            div()
                                .px_2()
                                .py_1()
                                .child(widgets::label(d.header.clone(), cx)),
                        )
                        .child(div().flex_1().min_h_0().child(diff_lines(
                            "authz-diff",
                            d.lines.clone(),
                            cx,
                        ))),
                )
            })
            .into_any_element()
    }

    fn form(&self, cx: &Context<Self>) -> Div {
        let busy = self.start_task.is_some();
        let personas = v_flex()
            .gap_1()
            .child(widgets::prop_label("Personas", cx))
            .when(self.personas.is_empty(), |el| {
                el.child(widgets::label("No personas. Create them in Personas.", cx))
            })
            .children(self.personas.iter().enumerate().map(|(i, p)| {
                let name = p.clone();
                Checkbox::new(("authz-persona", i))
                    .label(p.clone())
                    .checked(self.checked.contains(p))
                    .on_click(cx.listener(move |view, on: &bool, _, cx| {
                        if *on {
                            view.checked.insert(name.clone());
                        } else {
                            view.checked.remove(&name);
                        }
                        cx.notify();
                    }))
            }))
            .child(widgets::prop_label("Accounts", cx))
            .when(self.accounts.is_empty(), |el| {
                el.child(widgets::label("No vault accounts.", cx))
            })
            .children(self.accounts.iter().enumerate().map(|(i, a)| {
                let name = a.clone();
                Checkbox::new(("authz-account", i))
                    .label(a.clone())
                    .checked(self.checked_accounts.contains(a))
                    .on_click(cx.listener(move |view, on: &bool, _, cx| {
                        if *on {
                            view.checked_accounts.insert(name.clone());
                        } else {
                            view.checked_accounts.remove(&name);
                        }
                        cx.notify();
                    }))
            }))
            .child(
                Checkbox::new("authz-none")
                    .label("Include unauthenticated (none)")
                    .checked(self.include_none)
                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                        view.include_none = *on;
                        cx.notify();
                    })),
            );
        let targets = if self.mode == 0 {
            v_flex()
                .gap_3()
                .child(group("Host", widgets::input(&self.host, "Host", cx), cx))
                .child(group(
                    "Limit",
                    div()
                        .w(px(96.))
                        .child(widgets::input(&self.limit, "Limit", cx)),
                    cx,
                ))
        } else {
            v_flex().child(group(
                "Exchange ids",
                widgets::input(&self.ids, "Exchange ids", cx),
                cx,
            ))
        };
        v_flex()
            .gap_4()
            .child(widgets::heading("Run a matrix", cx))
            .child(personas)
            .child(group(
                "Targets",
                h_flex().child(widgets::choice(
                    "authz-targets",
                    &TARGETS,
                    self.mode,
                    cx,
                    |view: &mut Self, i, _, cx| {
                        view.mode = i;
                        cx.notify();
                    },
                )),
                cx,
            ))
            .child(targets)
            .child(group(
                "Rate (req/s)",
                div()
                    .w(px(200.))
                    .child(widgets::input(&self.rps, "Requests per second", cx)),
                cx,
            ))
            .child(h_flex().gap_1().child(widgets::heading("Live replay", cx)).child(
                widgets::help_text(
                    "live-replay-help",
                    "Live replay",
                    "Live (toolbar) replays new exchanges of Host (any host when empty) as the identities above.",
                ),
            ))
            .child(group("Methods", widgets::input(&self.live_methods, "Live methods", cx), cx))
            .child(group("Filter", widgets::input(&self.live_q, "Live filter", cx), cx))
            .child(
                Checkbox::new("authz-static")
                    .label("Also replay CSS, images, fonts and scripts")
                    .checked(self.include_static)
                    .on_click(cx.listener(|view, on: &bool, _, cx| {
                        view.include_static = *on;
                        cx.notify();
                    })),
            )
            .child(
                h_flex().child(
                    widgets::button("authz-run", "Run matrix", cx)
                        .primary()
                        .icon(IconName::Play)
                        .loading(busy)
                        .disabled(busy)
                        .on_click(cx.listener(|view, _, window, cx| view.start(window, cx))),
                ),
            )
    }

    fn row_detail(&self, row: &JobRow, cx: &Context<Self>) -> Div {
        let busy = self.open_task.is_some();
        let similarity = row.extra["similarity"]
            .as_f64()
            .map(|s| format!("{s:.3}"))
            .unwrap_or_default();
        v_flex()
            .gap_3()
            .pt_4()
            .border_t_1()
            .border_color(cx.theme().border)
            .child(widgets::heading(format!("Probe #{}", row.n), cx))
            .child(
                v_flex()
                    .gap_1()
                    .child(widgets::prop(
                        "Owner",
                        extra_str(row, "owner").to_owned(),
                        cx,
                    ))
                    .child(widgets::prop(
                        "Identity",
                        extra_str(row, "identity").to_owned(),
                        cx,
                    ))
                    .child(widgets::prop("Verdict", row.label.clone(), cx))
                    .child(widgets::prop("Status", row.status.to_string(), cx))
                    .child(widgets::prop("Similarity", similarity, cx))
                    .child(widgets::prop("Probe", row.x.clone(), cx))
                    .child(widgets::prop("Error", row.error.clone(), cx)),
            )
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        widgets::button("authz-open-probe", "Send probe to Repeater", cx)
                            .disabled(busy || row.x.is_empty())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.open(Open::Probe, window, cx)
                            })),
                    )
                    .child(
                        widgets::button("authz-open-owner", "Send owner to Repeater", cx)
                            .disabled(busy || extra_str(row, "owner").is_empty())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.open(Open::Owner, window, cx)
                            })),
                    ),
            )
    }
}

impl Render for AuthzPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let row = self.selected.and_then(|k| self.rows.get(k));
        let side_content = v_flex()
            .gap_4()
            .child(self.form(cx))
            .when_some(row, |el, r| el.child(self.row_detail(r, cx)));
        v_flex()
            .size_full()
            .min_h_0()
            .child(self.toolbar(cx))
            .when_some(self.list_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .when_some(self.error.clone(), |el, e| el.child(widgets::banner(e, t.danger)))
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("authz-split")
                        .child(resizable_panel().child(if self.job.is_none() {
                            widgets::empty(
                                "No authorization matrix",
                                "Pick personas and targets, then run the matrix. Every exchange is replayed as each identity; a 2xx response like the owner's is a possible bypass.",
                                cx,
                            )
                            .child(
                                widgets::button("authz-empty-run", "Run matrix", cx)
                                    .primary()
                                    .icon(IconName::Play)
                                    .disabled(self.start_task.is_some())
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.start(window, cx)
                                    })),
                            )
                            .into_any_element()
                        } else if self.matrix {
                            self.matrix_view(cx)
                        } else {
                            grid::table(&self.table, cx)
                                .accessibility_label("Authz probes")
                                .into_any_element()
                        }))
                        .child(
                            resizable_panel()
                                .size(px(380.))
                                .size_range(px(300.)..px(600.))
                                .child(side("authz-side", side_content, cx)),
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
    fn verdicts_map_to_tones() {
        assert_eq!(verdict_tone("same"), Some(Tone::Bypass));
        assert_eq!(verdict_tone("unauth-same"), Some(Tone::Bypass));
        assert_eq!(verdict_tone("public"), Some(Tone::Public));
        assert_eq!(verdict_tone("denied"), Some(Tone::Denied));
        assert_eq!(verdict_tone("differs"), None);
        assert_eq!(verdict_tone("error"), None);
    }

    #[test]
    fn matrix_groups_owners_by_identity() {
        let row = |owner: &str, identity: &str| -> JobRow {
            serde_json::from_value(
                json!({"label": "same", "extra": {"owner": owner, "identity": identity}}),
            )
            .unwrap()
        };
        let rows = [row("e1", "bob"), row("e1", "none"), row("e2", "bob")];
        let Matrix {
            owners,
            identities,
            cells,
        } = matrix(&rows);
        assert_eq!(owners, ["e1", "e2"]);
        assert_eq!(identities, ["bob", "none"]);
        assert_eq!(cells.get(&(1, 0)), Some(&2));
        assert_eq!(cells.get(&(1, 1)), None);
    }

    #[test]
    fn authz_rows_carry_extra() {
        let row: JobRow = serde_json::from_value(json!({
            "n": 1, "words": "e1 as bob", "status": 200, "label": "same", "x": "e9",
            "extra": {"identity": "bob", "owner": "e1", "similarity": 0.97, "verdict": "same"}
        }))
        .unwrap();
        assert_eq!(row.extra["identity"], "bob");
        assert_eq!(extra_str(&row, "owner"), "e1");
    }

    #[test]
    fn rps_rejects_non_finite_and_non_positive() {
        assert_eq!(parse_rps("2.5"), Some(2.5));
        assert_eq!(parse_rps(" 10 "), Some(10.0));
        for bad in ["0", "-1", "inf", "Infinity", "-inf", "NaN", "abc"] {
            assert_eq!(parse_rps(bad), None, "{bad:?}");
        }
    }
}

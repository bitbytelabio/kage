//! Discover: crawl a site or brute-force its content, then browse the jobs' results.

use gpui::{
    component::{
        ActiveTheme, Disableable, Sizable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use std::collections::HashMap;

use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill,
    grid::{self, Grid, GridRow},
    intruder::Personas,
    live::Job,
    preferences::Tool,
    shared::{self, Debounce, Handoff, JobRow, JobRows, ToolEvent},
    theme::{CAPTION, Typeset},
    widgets,
};

const TABS: [&str; 2] = ["Crawl", "Content discovery"];
pub(super) const PREFIX: &str = "discover:";
const MARKER: &str = "KAGEFUZZ";
/// The extension position when words come from a bundled or hosted list.
const EXT_MARKER: &str = "KAGEEXT";
const SOURCES: [&str; 3] = ["Typed", "Bundled", "Hosted"];
/// Recursion depth offered (0: off).
const MAX_DEPTH: i64 = 3;
/// Child jobs one finished level starts at most.
const MAX_CHILDREN: usize = 20;
/// Statuses whose directory-like paths recursion descends into.
const RECURSE_STATUSES: [i64; 7] = [200, 204, 301, 302, 307, 401, 403];

/// A content row's path: its payloads joined (word then extension).
fn content_path(r: &JobRow) -> String {
    match &r.words {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<String>()
            .trim_start_matches('/')
            .to_owned(),
        Value::String(s) => {
            let raw = match s.rsplit_once('/') {
                Some((word, ext))
                    if ext.is_empty() || (ext.starts_with('.') && !ext.contains('/')) =>
                {
                    format!("{word}{ext}")
                }
                _ => s.clone(),
            };
            raw.trim_start_matches('/').to_owned()
        }
        _ => r.words_text().trim_start_matches('/').to_owned(),
    }
}

/// The directories a finished content job found: rows with a recursing status whose path
/// has no `.`, at most `MAX_CHILDREN`, first occurrence kept.
fn child_dirs(rows: &[JobRow]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    rows.iter()
        .filter(|r| RECURSE_STATUSES.contains(&r.status))
        .map(|r| content_path(r).trim_matches('/').to_owned())
        .filter(|p| !p.is_empty() && !p.contains('.') && seen.insert(p.clone()))
        .take(MAX_CHILDREN)
        .collect()
}

/// A content job's arguments at `base` from its template (`url_suffix`: the markers).
fn job_args(template: &Value, base: &str) -> Value {
    let mut args = template.clone();
    let suffix = template["url_suffix"].as_str().unwrap_or(MARKER);
    args["url"] = json!(format!("{base}{suffix}"));
    args["label"] = json!(format!("{PREFIX} content {base}"));
    if let Some(m) = args.as_object_mut() {
        m.remove("url_suffix");
    }
    args
}

/// Comma-separated seed URLs, each checked.
fn seed_urls(text: &str) -> Result<Vec<String>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with("http://") || s.starts_with("https://") {
                Ok(s.to_owned())
            } else {
                Err(format!("Seed {s:?}: enter it as http(s)://…."))
            }
        })
        .collect()
}

/// An `intruder.wordlists` or `file.ls` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct ListItem {
    name: String,
    path: String,
}

#[derive(Deserialize)]
struct ListPage {
    items: Vec<ListItem>,
}

/// A content job that starts children when done: the levels left below it, and its
/// arguments with `url_suffix` (the markers after the base) instead of `url`.
#[derive(Clone)]
struct Recursion {
    depth_left: i64,
    template: Value,
}

/// Every word, then every word with each extension, first occurrence kept.
fn content_payloads(words: &str, extensions: &str) -> Vec<String> {
    let exts: Vec<&str> = extensions
        .split(',')
        .map(|e| e.trim().trim_start_matches('.'))
        .filter(|e| !e.is_empty())
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for word in words.lines().map(str::trim).filter(|w| !w.is_empty()) {
        let word = word.trim_start_matches('/');
        let variants =
            std::iter::once(word.to_owned()).chain(exts.iter().map(|e| format!("{word}.{e}")));
        for p in variants {
            if seen.insert(p.clone()) {
                out.push(p);
            }
        }
    }
    out
}

fn with_slash(url: &str) -> String {
    if url.ends_with('/') {
        url.to_owned()
    } else {
        format!("{url}/")
    }
}

fn parse_rps(raw: &str) -> Result<Option<f64>, &'static str> {
    let rps = raw.trim();
    if rps.is_empty() {
        return Ok(None);
    }
    match rps.parse::<f64>() {
        Ok(n) if n.is_finite() && n > 0.0 => Ok(Some(n)),
        _ => Err("RPS: enter a number above 0."),
    }
}

fn number(
    input: &Entity<InputState>,
    name: &str,
    range: std::ops::RangeInclusive<i64>,
    cx: &App,
) -> Result<i64, String> {
    match input.read(cx).value().trim().parse::<i64>() {
        Ok(n) if range.contains(&n) => Ok(n),
        _ => Err(format!(
            "{name}: enter {} to {}.",
            range.start(),
            range.end()
        )),
    }
}

pub(super) struct DiscoverView {
    tab: usize,
    crawl_url: Entity<InputState>,
    max_pages: Entity<InputState>,
    max_depth: Entity<InputState>,
    spa: bool,
    submit_forms: bool,
    /// The browser profile the crawl loads pages in (required for SPA).
    browser: Entity<InputState>,
    /// Exchange ids whose URLs seed the crawl too.
    crawl_from: Entity<InputState>,
    avoid: Entity<InputState>,
    max_actions: Entity<InputState>,
    rps: Entity<InputState>,
    pool: Entity<InputState>,
    /// Where content discovery's words come from (`SOURCES`).
    source: usize,
    wordlists: Vec<ListItem>,
    wordlist: usize,
    hosted: Vec<ListItem>,
    hosted_ix: usize,
    lists_task: Option<Task<()>>,
    depth: Entity<InputState>,
    /// Content jobs that start children when done, by job id.
    recursion: HashMap<i64, Recursion>,
    /// The base URL of each content job this view started.
    bases: HashMap<i64, String>,
    control_task: Option<Task<()>>,
    /// Row reads of finished recursing jobs, by job id: several can finish at once.
    recurse_tasks: HashMap<i64, Task<()>>,
    /// Recursion children being started, by [`Self::next_child`] number.
    child_tasks: HashMap<u64, Task<()>>,
    next_child: u64,
    /// Recursion children by parent job, shown indented under it.
    children: HashMap<i64, Vec<i64>>,
    base_url: Entity<InputState>,
    words: Entity<EditorState>,
    extensions: Entity<InputState>,
    concurrency: Entity<InputState>,
    personas: Personas,
    /// The persona key crawls and content discovery send as; "" = none.
    persona: String,
    jobs: Vec<Job>,
    job: Option<i64>,
    /// The shown job is a crawl (else content discovery).
    job_crawl: bool,
    rows: Vec<JobRow>,
    hide_404: bool,
    crawl_table: Entity<TableState<Grid>>,
    content_table: Entity<TableState<Grid>>,
    task: Option<Task<()>>,
    rows_task: Option<Task<()>>,
    file_task: Option<Task<()>>,
    debounce: Debounce,
    error: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for DiscoverView {}

impl DiscoverView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let crawl_table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("URL", 420.),
                ("Depth", 60.),
                ("Status code", 90.),
                ("Length", 80.),
                ("Time ms", 80.),
            ]),
            window,
            cx,
        );
        let content_table = grid::state(
            Grid::new(&[
                ("#", 50.),
                ("Path", 360.),
                ("Status code", 90.),
                ("Length", 80.),
                ("Words", 70.),
            ]),
            window,
            cx,
        );
        let open = |view: &mut Self,
                    table: &Entity<TableState<Grid>>,
                    e: &TableEvent,
                    _: &mut Window,
                    cx: &mut Context<Self>| {
            if let TableEvent::DoubleClickedRow(row) = e
                && let Some(key) = table.read(cx).delegate().key(*row)
                && let Some(r) = view.rows.get(key)
                && !r.x.is_empty()
            {
                let url = if view.is_crawl() {
                    r.words_text()
                } else {
                    // Content jobs are labelled `discover: content <base>`.
                    let base = view
                        .job
                        .and_then(|id| view.jobs.iter().find(|j| j.id == id))
                        .and_then(|j| j.label.strip_prefix(PREFIX))
                        .map(|l| l.trim().trim_start_matches("content").trim())
                        .unwrap_or_default();
                    format!("{base}{}", content_path(r))
                };
                cx.emit(ToolEvent::SendTo(
                    Tool::Repeater,
                    Handoff::Exchange {
                        id: r.x.clone(),
                        url,
                    },
                ));
            }
        };
        let subscriptions = vec![
            cx.subscribe_in(&crawl_table, window, open),
            cx.subscribe_in(&content_table, window, open),
        ];
        let filled = |placeholder: &'static str,
                      value: &'static str,
                      window: &mut Window,
                      cx: &mut Context<Self>| {
            let f = field(placeholder, window, cx);
            fill(&f, value, window, cx);
            f
        };
        Self {
            tab: 0,
            crawl_url: field("https://example.com/", window, cx),
            max_pages: filled("200", "200", window, cx),
            max_depth: filled("5", "5", window, cx),
            spa: false,
            submit_forms: false,
            browser: field("Browser profile", window, cx),
            crawl_from: field("Exchange ids (comma-separated)", window, cx),
            avoid: field("Avoid regex (default: logout, delete …)", window, cx),
            max_actions: filled("30", "30", window, cx),
            rps: field("RPS", window, cx),
            pool: field("default", window, cx),
            source: 0,
            wordlists: Vec::new(),
            wordlist: 0,
            hosted: Vec::new(),
            hosted_ix: 0,
            lists_task: None,
            depth: filled("0", "0", window, cx),
            recursion: HashMap::new(),
            bases: HashMap::new(),
            control_task: None,
            recurse_tasks: HashMap::new(),
            child_tasks: HashMap::new(),
            next_child: 0,
            children: HashMap::new(),
            base_url: field("https://example.com/", window, cx),
            words: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(true)
                    .placeholder("One word per line: admin, backup, .git, …")
            }),
            extensions: field("php,bak", window, cx),
            concurrency: filled("5", "5", window, cx),
            personas: Personas::default(),
            persona: String::new(),
            jobs: Vec::new(),
            job: None,
            job_crawl: false,
            rows: Vec::new(),
            hide_404: true,
            crawl_table,
            content_table,
            task: None,
            rows_task: None,
            file_task: None,
            debounce: Debounce::default(),
            error: None,
            _subscriptions: subscriptions,
        }
    }

    /// Initial loads once the daemon answers.
    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas
            .load(|v: &mut Self| &mut v.personas, window, cx);
        self.load_lists(window, cx);
    }

    /// Bundled wordlists and hosted files for the content word source.
    fn load_lists(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.lists_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let bundled: ListPage =
                    super::live::call(&mut api, false, "intruder.wordlists", json!({})).await?;
                let hosted: ListPage =
                    super::live::call(&mut api, false, "file.ls", json!({})).await?;
                Ok((bundled.items, hosted.items))
            },
            |view: &mut Self, result: Result<(Vec<ListItem>, Vec<ListItem>), String>, _, cx| {
                view.lists_task = None;
                match result {
                    Ok((bundled, hosted)) => {
                        view.wordlists = bundled;
                        view.hosted = hosted;
                        if view.wordlist >= view.wordlists.len() {
                            view.wordlist = 0;
                        }
                        if view.hosted_ix >= view.hosted.len() {
                            view.hosted_ix = 0;
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    /// Opens Content discovery with `url` as the base (Site map "Discover content here").
    pub(super) fn open(&mut self, handoff: Handoff, window: &mut Window, cx: &mut Context<Self>) {
        let url = match handoff {
            Handoff::Text(url) | Handoff::Exchange { url, .. } => url,
            _ => return,
        };
        self.tab = 1;
        fill(&self.base_url, url, window, cx);
        cx.notify();
    }

    /// Pause, Resume, Cancel or Restart job `id`.
    fn control(&mut self, op: &'static str, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        self.control_task = Some(shared::request(
            window,
            cx,
            true,
            op,
            json!({"job": id.to_string()}),
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.control_task = None;
                if let Err(e) = result {
                    view.error = Some(e);
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// A content job with recursion left finished: starts a child per directory it found.
    fn recurse(&mut self, id: i64, window: &mut Window, cx: &mut Context<Self>) {
        let Some(rec) = self.recursion.remove(&id) else {
            return;
        };
        let Some(base) = self.bases.get(&id).cloned() else {
            return;
        };
        let task = shared::request(
            window,
            cx,
            false,
            "job.rows",
            json!({"job": id.to_string(), "sort": "n", "limit": 5000}),
            move |view: &mut Self, result: Result<JobRows, String>, window, cx| {
                view.recurse_tasks.remove(&id);
                let rows = match result {
                    Ok(rows) => rows.items,
                    Err(e) => {
                        view.error = Some(format!("Recursion of job #{id}: {e}"));
                        return;
                    }
                };
                for dir in child_dirs(&rows) {
                    let dir = dir.trim_matches('/');
                    if dir.is_empty() {
                        continue;
                    }
                    let child_base = format!("{base}{dir}/");
                    let args = job_args(&rec.template, &child_base);
                    let child = Recursion {
                        depth_left: rec.depth_left - 1,
                        template: rec.template.clone(),
                    };
                    view.start_child(args, child_base, child, id, window, cx);
                }
            },
        );
        self.recurse_tasks.insert(id, task);
    }

    /// Starts one recursion child of `parent`.
    fn start_child(
        &mut self,
        mut args: Value,
        base: String,
        rec: Recursion,
        parent: i64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        Personas::arg(&mut args, &self.persona);
        let n = self.next_child;
        self.next_child += 1;
        let task = shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            move |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.child_tasks.remove(&n);
                match result {
                    Ok(v) => {
                        if let Some(id) = v["job"].as_str().and_then(shared::job_number) {
                            view.bases.insert(id, base.clone());
                            view.children.entry(parent).or_default().push(id);
                            if rec.depth_left > 0 {
                                view.recursion.insert(id, rec.clone());
                            }
                            cx.notify();
                        }
                    }
                    Err(e) => view.error = Some(format!("Recursion: {e}")),
                }
            },
        );
        self.child_tasks.insert(n, task);
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas = Personas::default();
        self.persona.clear();
        self.jobs.clear();
        self.job = None;
        self.rows.clear();
        self.task = None;
        self.rows_task = None;
        self.recurse_tasks.clear();
        self.child_tasks.clear();
        self.next_child = 0;
        self.recursion.clear();
        self.bases.clear();
        self.children.clear();
        self.hosted.clear();
        self.hosted_ix = 0;
        self.wordlists.clear();
        self.wordlist = 0;
        self.lists_task = None;
        self.control_task = None;
        self.file_task = None;
        self.job_crawl = false;
        self.debounce.cancel();
        self.error = None;
        for f in [
            &self.crawl_url,
            &self.base_url,
            &self.crawl_from,
            &self.browser,
        ] {
            fill(f, "", window, cx);
        }
        self.words.update(cx, |w, cx| w.set_value("", window, cx));
        self.update_table(cx);
    }

    fn is_crawl(&self) -> bool {
        self.job_crawl
    }

    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        let mine: Vec<Job> = jobs
            .iter()
            .filter(|j| j.label.starts_with(PREFIX))
            .cloned()
            .collect();
        let finished: Vec<i64> = mine
            .iter()
            .filter(|j| j.state == "done")
            .filter(|j| self.recursion.get(&j.id).is_some_and(|r| r.depth_left > 0))
            .map(|j| j.id)
            .collect();
        for id in finished {
            self.recurse(id, window, cx);
        }
        let changed = self.job.is_some_and(|id| {
            let old = self.jobs.iter().find(|j| j.id == id);
            let new = mine.iter().find(|j| j.id == id);
            old != new
        });
        self.jobs = mine;
        if changed {
            self.debounce
                .schedule(window, cx, 1000, |view: &mut Self, window, cx| {
                    view.load_rows(window, cx)
                });
        }
        cx.notify();
    }

    /// Shows job `id`'s rows; `crawl` picks the crawl or the content discovery columns.
    fn select_job(&mut self, id: i64, crawl: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.job = Some(id);
        self.job_crawl = crawl;
        self.rows.clear();
        self.hide_404 = !crawl;
        self.update_table(cx);
        self.load_rows(window, cx);
    }

    fn load_rows(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(job) = self.job else { return };
        self.rows_task = Some(shared::request(
            window,
            cx,
            false,
            "job.rows",
            json!({"job": job.to_string(), "sort": "n", "limit": 5000}),
            move |view: &mut Self, result: Result<JobRows, String>, _, cx| {
                view.rows_task = None;
                if view.job != Some(job) {
                    return;
                }
                match result {
                    Ok(rows) => {
                        view.rows = rows.items;
                        view.update_table(cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    fn update_table(&mut self, cx: &mut Context<Self>) {
        let crawl = self.is_crawl();
        let hide = self.hide_404;
        let rows: Vec<GridRow> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| !(hide && r.status == 404))
            .map(|(i, r)| {
                let status = if r.status == 0 {
                    String::new()
                } else {
                    r.status.to_string()
                };
                let cells: Vec<String> = if crawl {
                    vec![
                        r.n.to_string(),
                        r.words_text(),
                        r.label.clone(),
                        status,
                        r.len.to_string(),
                        r.ms.to_string(),
                    ]
                } else {
                    vec![
                        r.n.to_string(),
                        format!("/{}", content_path(r)),
                        status,
                        r.len.to_string(),
                        r.wc.to_string(),
                    ]
                };
                GridRow::new(i, cells)
            })
            .collect();
        let table = if crawl {
            &self.crawl_table
        } else {
            &self.content_table
        };
        table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            cx.notify();
        });
        cx.notify();
    }

    /// Starts a `job.start` with `args` and the chosen persona.
    fn start(&mut self, mut args: Value, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        Personas::arg(&mut args, &self.persona);
        let crawl = args["kind"] == "crawl";
        let recursion = args
            .as_object_mut()
            .and_then(|m| Some((m.remove("base")?, m.remove("recursion")?)));
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(v) => {
                        if let Some(id) = v["job"].as_str().and_then(shared::job_number) {
                            if let Some((base, rec)) = &recursion {
                                view.bases
                                    .insert(id, base.as_str().unwrap_or_default().to_owned());
                                let depth_left = rec["depth"].as_i64().unwrap_or(0);
                                if depth_left > 0 {
                                    view.recursion.insert(
                                        id,
                                        Recursion {
                                            depth_left,
                                            template: rec["template"].clone(),
                                        },
                                    );
                                }
                            }
                            view.select_job(id, crawl, window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    /// `rps` and `pool` of a job, when filled.
    fn pacing(&self, args: &mut Value, cx: &App) -> Result<(), String> {
        if let Some(n) = parse_rps(&self.rps.read(cx).value())? {
            args["rps"] = json!(n);
        }
        let pool = self.pool.read(cx).value().trim().to_owned();
        if !pool.is_empty() {
            args["pool"] = json!(pool);
        }
        Ok(())
    }

    fn start_crawl(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prepared = (|| {
            let seeds = seed_urls(&self.crawl_url.read(cx).value())?;
            let from: Vec<String> = self
                .crawl_from
                .read(cx)
                .value()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if seeds.is_empty() && from.is_empty() {
                return Err("Enter a start URL or exchange ids.".to_owned());
            }
            let profile = self.browser.read(cx).value().trim().to_owned();
            if self.spa && profile.is_empty() {
                return Err("Browser (SPA) crawls in a browser profile: enter its name.".to_owned());
            }
            let mut args = json!({
                "kind": "crawl",
                "max_pages": number(&self.max_pages, "Max pages", 1..=100_000, cx)?,
                "max_depth": number(&self.max_depth, "Max depth", 0..=100, cx)?,
                "spa": self.spa,
                "submit_forms": self.submit_forms,
                "label": format!("{PREFIX} crawl {}", seeds.first().or(from.first()).cloned().unwrap_or_default()),
            });
            if !seeds.is_empty() {
                args["url"] = json!(seeds.join(","));
            }
            if !from.is_empty() {
                args["ids"] = json!(from);
            }
            if !profile.is_empty() {
                args["browser"] = json!(profile);
            }
            if self.spa {
                args["max_actions"] = json!(number(&self.max_actions, "Max actions", 1..=200, cx)?);
            }
            let avoid = self.avoid.read(cx).value().trim().to_owned();
            if !avoid.is_empty() {
                args["avoid"] = json!(avoid);
            }
            self.pacing(&mut args, cx)?;
            Ok(args)
        })();
        match prepared {
            Ok(args) => self.start(args, window, cx),
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
    }

    /// The content job's arguments but its base: `url` holds only the markers after the base
    /// (`url_suffix`); recursion children reuse it.
    fn content_args(&self, cx: &App) -> Result<Value, String> {
        let extensions: Vec<String> = self
            .extensions
            .read(cx)
            .value()
            .split(',')
            .map(|e| e.trim().trim_start_matches('.'))
            .filter(|e| !e.is_empty())
            .map(|e| format!(".{e}"))
            .collect();
        let mut args = json!({
            "kind": "intruder",
            "method": "GET",
            "concurrency": number(&self.concurrency, "Concurrency", 1..=50, cx)?,
        });
        let list = match self.source {
            1 => self
                .wordlists
                .get(self.wordlist)
                .map(|w| format!("wordlist:{}", w.name))
                .ok_or("Pick a bundled wordlist (none loaded yet).")?,
            2 => self
                .hosted
                .get(self.hosted_ix)
                .map(|f| format!("file:{}", f.path))
                .ok_or("Pick a hosted file (Scripts › Files hosts them).")?,
            _ => {
                let payloads = content_payloads(
                    &self.words.read(cx).value(),
                    &self.extensions.read(cx).value(),
                );
                if payloads.is_empty() {
                    return Err("Add at least one word to try.".to_owned());
                }
                args["marker"] = json!(MARKER);
                args["payloads"] = json!(payloads);
                args["attack"] = json!("sniper");
                args["url_suffix"] = json!(MARKER);
                return Ok(args);
            }
        };
        if extensions.is_empty() {
            args["markers"] = json!([MARKER]);
            args["sets"] = json!([list]);
            args["attack"] = json!("sniper");
            args["url_suffix"] = json!(MARKER);
        } else {
            // Every word bare and with each extension: a second position after the word.
            let mut exts = vec![String::new()];
            exts.extend(extensions);
            args["markers"] = json!([MARKER, EXT_MARKER]);
            args["sets"] = json!([list, exts]);
            args["attack"] = json!("cluster_bomb");
            args["url_suffix"] = json!(format!("{MARKER}{EXT_MARKER}"));
        }
        Ok(args)
    }

    fn start_content(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let base = self.base_url.read(cx).value().trim().to_owned();
        let prepared = (|| {
            if !base.starts_with("http://") && !base.starts_with("https://") {
                return Err("Enter the base URL as http(s)://….".to_owned());
            }
            let mut args = self.content_args(cx)?;
            let depth = number(&self.depth, "Depth", 0..=MAX_DEPTH, cx)?;
            self.pacing(&mut args, cx)?;
            Ok((args, depth))
        })();
        match prepared {
            Ok((template, depth)) => {
                let base = with_slash(&base);
                let mut args = job_args(&template, &base);
                args["base"] = json!(base);
                args["recursion"] = json!({"depth": depth, "template": template});
                self.start(args, window, cx)
            }
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
    }

    fn pacing_fields(&self, cx: &Context<Self>) -> Div {
        h_flex()
            .gap_2()
            .child(widgets::label("RPS", cx))
            .child(
                div()
                    .w(px(56.))
                    .child(widgets::input(&self.rps, "Requests per second", cx)),
            )
            .child(widgets::label("Pool", cx))
            .child(
                div()
                    .w(px(90.))
                    .child(widgets::input(&self.pool, "Pool", cx)),
            )
    }

    /// One job in the list (children indented under their parent) with its controls.
    fn job_item(&self, job: &Job, indent: usize, cx: &Context<Self>) -> AnyElement {
        let t = cx.theme();
        let id = job.id;
        let crawl = job.kind == "crawl";
        let active = self.job == Some(id);
        let hover = t.list_hover;
        let busy = self.control_task.is_some();
        let running = matches!(job.state.as_str(), "running" | "queued");
        let paused = job.state == "paused";
        let control = |op: &'static str, label: &'static str, on: bool| {
            widgets::button(
                ElementId::Name(format!("discover-{op}-{id}").into()),
                label,
                cx,
            )
            .ghost()
            .xsmall()
            .disabled(busy || !on)
            .on_click(cx.listener(move |view, _, window, cx| {
                cx.stop_propagation();
                view.control(op, id, window, cx)
            }))
        };
        v_flex()
            .id(("discover-job", id as usize))
            .pl(px(12. + 16. * indent as f32))
            .pr_3()
            .py_1()
            .gap(px(2.))
            .when(active, |el| el.bg(t.list_active))
            .when(!active, |el| el.hover(move |el| el.bg(hover)))
            .child(div().truncate().child(format!(
                "{}#{id} {}",
                if indent > 0 { "↳ " } else { "" },
                job.label.trim_start_matches(PREFIX).trim()
            )))
            .child(
                div()
                    .typeset(CAPTION)
                    .text_color(t.muted_foreground)
                    .child(format!("{} · {} / {}", job.state, job.done, job.planned)),
            )
            .when(!job.error.is_empty(), |el| {
                el.child(
                    div()
                        .typeset(CAPTION)
                        .text_color(t.danger)
                        .truncate()
                        .child(job.error.clone()),
                )
            })
            .child(
                h_flex()
                    .gap_1()
                    .child(control("job.pause", "Pause", running))
                    .child(control("job.resume", "Resume", paused))
                    .child(control("job.cancel", "Cancel", running || paused))
                    .child(control("job.restart", "Restart", !running)),
            )
            .on_click(
                cx.listener(move |view, _, window, cx| view.select_job(id, crawl, window, cx)),
            )
            .into_any_element()
    }

    /// The jobs in list order: each parent followed by its recursion children.
    fn job_items(&self, cx: &Context<Self>) -> Vec<AnyElement> {
        let child_ids: std::collections::HashSet<i64> =
            self.children.values().flatten().copied().collect();
        let mut out = Vec::new();
        let mut stack: Vec<(i64, usize)> = self
            .jobs
            .iter()
            .rev()
            .filter(|j| !child_ids.contains(&j.id))
            .map(|j| (j.id, 0))
            .collect();
        while let Some((id, indent)) = stack.pop() {
            let Some(job) = self.jobs.iter().find(|j| j.id == id) else {
                continue;
            };
            out.push(self.job_item(job, indent, cx));
            if let Some(kids) = self.children.get(&id) {
                stack.extend(kids.iter().rev().map(|&k| (k, indent + 1)));
            }
        }
        out
    }

    fn persona_choice(&self, id: &'static str, cx: &Context<Self>) -> impl IntoElement {
        self.personas.dropdown(
            id,
            &self.persona,
            |v: &mut Self| &mut v.personas,
            cx,
            |view: &mut Self, key, _, cx| {
                view.persona = key;
                cx.notify();
            },
        )
    }

    fn form(&self, cx: &Context<Self>) -> Div {
        let busy = self.task.is_some();
        if self.tab == 0 {
            return v_flex()
                .p_3()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Start URLs", cx))
                        .child(div().flex_1().child(widgets::input(
                            &self.crawl_url,
                            "Start URLs (comma-separated)",
                            cx,
                        )))
                        .child(widgets::label("From exchanges", cx))
                        .child(div().w(px(200.)).child(widgets::input(
                            &self.crawl_from,
                            "From exchange ids",
                            cx,
                        ))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Avoid", cx))
                        .child(
                            div()
                                .flex_1()
                                .child(widgets::input(&self.avoid, "Avoid regex", cx)),
                        )
                        .child(self.pacing_fields(cx)),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Max pages", cx))
                        .child(div().w(px(80.)).child(widgets::input(
                            &self.max_pages,
                            "Max pages",
                            cx,
                        )))
                        .child(widgets::label("Max depth", cx))
                        .child(div().w(px(60.)).child(widgets::input(
                            &self.max_depth,
                            "Max depth",
                            cx,
                        )))
                        .child(widgets::label("Browser profile", cx))
                        .child(div().w(px(150.)).child(widgets::input(
                            &self.browser,
                            "Browser profile",
                            cx,
                        )))
                        .child(
                            Checkbox::new("crawl-spa")
                                .label("SPA (explore app states)")
                                .checked(self.spa)
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.spa = *on;
                                    cx.notify();
                                })),
                        )
                        .when(self.spa, |el| {
                            el.child(widgets::label("Max actions", cx)).child(
                                div().w(px(56.)).child(widgets::input(
                                    &self.max_actions,
                                    "Max actions",
                                    cx,
                                )),
                            )
                        })
                        .child(
                            Checkbox::new("crawl-forms")
                                .label("Submit forms")
                                .checked(self.submit_forms)
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.submit_forms = *on;
                                    cx.notify();
                                })),
                        )
                        .child(self.persona_choice("crawl-persona", cx))
                        .child(div().flex_1())
                        .child(
                            widgets::button("crawl-start", "Start crawl", cx)
                                .primary()
                                .disabled(busy)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.start_crawl(window, cx)),
                                ),
                        ),
                );
        }
        let t = cx.theme();
        v_flex()
            .p_3()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::label("Base URL", cx))
                    .child(
                        div()
                            .flex_1()
                            .child(widgets::input(&self.base_url, "Base URL", cx)),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::label("Words", cx))
                    .child(widgets::choice("content-source", &SOURCES, self.source, cx, |view, i, _, cx| {
                        view.source = i;
                        cx.notify();
                    }))
                    .when(self.source == 1, |el| {
                        let names: Vec<SharedString> = self
                            .wordlists
                            .iter()
                            .map(|w| w.name.clone().into())
                            .collect();
                        el.child(widgets::choice_list("content-wordlist", names, self.wordlist, cx, |view, i, _, cx| {
                            view.wordlist = i;
                            cx.notify();
                        }))
                    })
                    .when(self.source == 2, |el| {
                        let names: Vec<SharedString> =
                            self.hosted.iter().map(|f| f.name.clone().into()).collect();
                        el.child(widgets::choice_list("content-hosted", names, self.hosted_ix, cx, |view, i, _, cx| {
                            view.hosted_ix = i;
                            cx.notify();
                        }))
                    })
                    .when(self.source != 0, |el| {
                        el.child(widgets::help_text(
                            "discover-ext-help",
                            "Extensions",
                            "Extensions add a second position: each word is tried bare and with each extension.",
                        ))
                    }),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_start()
                    .child(
                        div()
                            .flex_1()
                            .when(self.source != 0, |el| el.opacity(0.5))
                            .h(px(130.))
                            .rounded(px(6.))
                            .border_1()
                            .border_color(t.border)
                            .overflow_hidden()
                            .child(
                                Editor::new(&self.words)
                                    .bordered(false)
                                    .aria_label("Words")
                                    .h(relative(1.)),
                            ),
                    )
                    .child(
                        v_flex()
                            .w(px(230.))
                            .gap_2()
                            .child(widgets::button("words-load", "Load…", cx).on_click(
                                cx.listener(|view, _, window, cx| {
                                    view.file_task = Some(shared::pick_file(
                                        window,
                                        cx,
                                        |view: &mut Self, result, window, cx| {
                                            view.file_task = None;
                                            match result {
                                                Ok(Some(bytes)) => {
                                                    let text = String::from_utf8_lossy(&bytes)
                                                        .into_owned();
                                                    view.words.update(cx, |w, cx| {
                                                        w.set_value(text, window, cx)
                                                    });
                                                }
                                                Ok(None) => {}
                                                Err(e) => view.error = Some(e),
                                            }
                                        },
                                    ));
                                }),
                            ))
                            .child(widgets::label("Extensions", cx))
                            .child(widgets::input(&self.extensions, "Extensions", cx))
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(widgets::label("Concurrency", cx))
                                    .child(div().w(px(56.)).child(widgets::input(
                                        &self.concurrency,
                                        "Concurrency",
                                        cx,
                                    ))),
                            )
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(widgets::label("Depth", cx))
                                    .child(div().w(px(44.)).child(widgets::input(
                                        &self.depth,
                                        "Recursion depth",
                                        cx,
                                    )))
                                    .child(widgets::help_text(
                                        "discover-depth-help",
                                        "Recursion depth",
                                        "0–3: how many levels to recurse into directories found.",
                                    )),
                            )
                            .child(self.pacing_fields(cx))
                            .child(self.persona_choice("content-persona", cx))
                            .child(
                                widgets::button("content-start", "Start discovery", cx)
                                    .primary()
                                    .disabled(busy)
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.start_content(window, cx)
                                    })),
                            ),
                    ),
            )
    }
}

impl Render for DiscoverView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let m = widgets::metrics(cx);
        let width = window.viewport_size().width;
        let labels: Vec<SharedString> = TABS.map(SharedString::from).into();
        let jobs = self.job_items(cx);
        let crawl = self.is_crawl();
        let selected_error = self
            .job
            .and_then(|id| self.jobs.iter().find(|j| j.id == id))
            .map(|j| j.error.clone())
            .filter(|e| !e.is_empty());
        let table = if self.job.is_none() {
            widgets::empty(
                "No discovery job selected",
                "Start a crawl or a content discovery above, or pick a job on the left.",
                cx,
            )
            .into_any_element()
        } else if crawl {
            grid::table(&self.crawl_table, cx)
                .accessibility_label("Crawl results")
                .into_any_element()
        } else {
            grid::table(&self.content_table, cx)
                .accessibility_label("Content discovery results")
                .into_any_element()
        };
        widgets::island(cx)
            .child(h_flex().flex_none().px_2().py_1().child(widgets::tabs(
                "discover-tab",
                &labels,
                self.tab,
                true,
                cx,
                |view: &mut Self, i, _, cx| {
                    view.tab = i;
                    cx.notify();
                },
            )))
            .child(self.form(cx))
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .border_t_1()
                    .border_color(t.border)
                    .child(
                        h_resizable("discover-split")
                            .child(
                                resizable_panel()
                                    .size(width * 0.22)
                                    .size_range(px(180.)..width * 0.4)
                                    .child(
                                        v_flex()
                                            .size_full()
                                            .child(
                                                div()
                                                    .px_3()
                                                    .py_2()
                                                    .child(widgets::heading("Jobs", cx)),
                                            )
                                            .child(
                                                v_flex()
                                                    .id("discover-jobs")
                                                    .flex_1()
                                                    .min_h_0()
                                                    .overflow_y_scroll()
                                                    .when(self.jobs.is_empty(), |el| {
                                                        el.child(
                                                            div()
                                                                .px_3()
                                                                .text_color(t.muted_foreground)
                                                                .child("No discovery jobs yet"),
                                                        )
                                                    })
                                                    .children(jobs),
                                            ),
                                    ),
                            )
                            .child(
                                resizable_panel().child(
                                    v_flex()
                                        .size_full()
                                        .border_l_1()
                                        .border_color(t.border)
                                        .child(
                                            h_flex()
                                                .h(m.control + px(10.))
                                                .px_3()
                                                .gap_2()
                                                .child(widgets::heading("Results", cx))
                                                .child(div().flex_1())
                                                .child(
                                                    Checkbox::new("hide-404")
                                                        .label("Hide 404")
                                                        .checked(self.hide_404)
                                                        .disabled(self.job.is_none())
                                                        .on_click(cx.listener(
                                                            |view, on: &bool, _, cx| {
                                                                view.hide_404 = *on;
                                                                view.update_table(cx);
                                                            },
                                                        )),
                                                )
                                                .child(widgets::help_text(
                                                    "discover-results-help",
                                                    "Results",
                                                    "Double-click a row to send it to Repeater.",
                                                )),
                                        )
                                        .when_some(selected_error, |el, e| {
                                            el.child(widgets::banner(e, t.danger))
                                        })
                                        .child(div().flex_1().min_h_0().child(table)),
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
    fn recursion_children_and_seeds() {
        let row = |words: Value, status| JobRow {
            words,
            status,
            ..JobRow::default()
        };
        let rows = [
            row(json!("admin"), 301),
            row(json!("index.php"), 200),
            row(json!(["api", ""]), 403),
            row(json!(["api", ".bak"]), 200),
            row(json!("missing"), 404),
            row(json!("admin"), 200),
        ];
        assert_eq!(child_dirs(&rows), ["admin", "api"]);
        let many: Vec<JobRow> = (0..30).map(|i| row(json!(format!("d{i}")), 200)).collect();
        assert_eq!(child_dirs(&many).len(), MAX_CHILDREN);
        assert_eq!(
            seed_urls(" https://a.test/, http://b.test ,").expect("two seeds"),
            ["https://a.test/", "http://b.test"]
        );
        assert!(seed_urls("ftp://x").is_err());
        let args = job_args(
            &json!({"kind": "intruder", "url_suffix": "KAGEFUZZKAGEEXT"}),
            "https://a.test/api/",
        );
        assert_eq!(args["url"], "https://a.test/api/KAGEFUZZKAGEEXT");
        assert_eq!(args["label"], "discover: content https://a.test/api/");
        assert!(args.get("url_suffix").is_none());
    }

    #[test]
    fn content_payloads_expand_extensions() {
        assert_eq!(
            content_payloads("admin\n/backup\n\nadmin\n", "php, .bak"),
            [
                "admin",
                "admin.php",
                "admin.bak",
                "backup",
                "backup.php",
                "backup.bak"
            ]
        );
        assert!(content_payloads(" \n", "php").is_empty());
        assert_eq!(with_slash("http://a"), "http://a/");
        assert_eq!(with_slash("http://a/"), "http://a/");
    }

    #[test]
    fn content_path_strips_extension_slash_and_normalizes_dirs() {
        let row = |words: Value, status| JobRow {
            words,
            status,
            ..JobRow::default()
        };
        assert_eq!(content_path(&row(json!("admin/.php"), 200)), "admin.php");
        assert_eq!(content_path(&row(json!("admin/"), 301)), "admin");
        assert_eq!(content_path(&row(json!("/admin/.php"), 200)), "admin.php");
        assert_eq!(content_path(&row(json!("/admin/"), 301)), "admin");
        assert_eq!(
            content_path(&row(json!("api/v1/.json"), 200)),
            "api/v1.json"
        );
        assert_eq!(content_path(&row(json!("api/v1/"), 200)), "api/v1");
        assert_eq!(content_path(&row(json!("/api/v1"), 200)), "api/v1");
        assert_eq!(content_path(&row(json!(".git/"), 200)), ".git");
        assert_eq!(content_path(&row(json!("/.git"), 200)), ".git");
        assert_eq!(content_path(&row(json!(["/api", ".bak"]), 200)), "api.bak");

        let rows = [
            row(json!("admin/"), 301),
            row(json!("/admin/"), 200),
            row(json!("admin/.php"), 200),
            row(json!("/api/v1/"), 403),
            row(json!("/"), 200),
        ];
        assert_eq!(child_dirs(&rows), ["admin", "api/v1"]);
    }

    #[test]
    fn parse_rps_rejects_non_finite() {
        assert_eq!(parse_rps(""), Ok(None));
        assert_eq!(parse_rps("2.5"), Ok(Some(2.5)));
        for bad in ["0", "-2", "inf", "Infinity", "-Infinity", "NaN"] {
            assert!(parse_rps(bad).is_err(), "expected error for {bad:?}");
        }
    }
}

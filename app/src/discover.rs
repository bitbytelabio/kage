//! Discover: crawl a site or brute-force its content, then browse the jobs' results.

use gpui::{
    component::{
        ActiveTheme, Disableable,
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
const PREFIX: &str = "discover:";
const MARKER: &str = "KAGEFUZZ";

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
    /// The browser profile a SPA crawl runs in.
    browser: Entity<InputState>,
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
                    format!("{base}{}", r.words_text())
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
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas = Personas::default();
        self.persona.clear();
        self.jobs.clear();
        self.job = None;
        self.rows.clear();
        self.task = None;
        self.rows_task = None;
        self.debounce.cancel();
        self.error = None;
        for f in [&self.crawl_url, &self.base_url] {
            fill(f, "", window, cx);
        }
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
                        format!("/{}", r.words_text()),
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
                            view.select_job(id, crawl, window, cx);
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn start_crawl(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url = self.crawl_url.read(cx).value().trim().to_owned();
        let prepared = (|| {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err("Enter the start URL as http(s)://….".to_owned());
            }
            let profile = self.browser.read(cx).value().trim().to_owned();
            if self.spa && profile.is_empty() {
                return Err("Browser (SPA) crawls in a browser profile: enter its name.".to_owned());
            }
            Ok((
                number(&self.max_pages, "Max pages", 1..=100_000, cx)?,
                number(&self.max_depth, "Max depth", 0..=100, cx)?,
                profile,
            ))
        })();
        match prepared {
            Ok((pages, depth, profile)) => {
                let mut args = json!({
                    "kind": "crawl",
                    "url": url,
                    "max_pages": pages,
                    "max_depth": depth,
                    "spa": self.spa,
                    "submit_forms": self.submit_forms,
                    "label": format!("{PREFIX} crawl {url}"),
                });
                if self.spa {
                    args["browser"] = json!(profile);
                }
                self.start(args, window, cx)
            }
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
    }

    fn start_content(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let base = self.base_url.read(cx).value().trim().to_owned();
        let prepared = (|| {
            if !base.starts_with("http://") && !base.starts_with("https://") {
                return Err("Enter the base URL as http(s)://….".to_owned());
            }
            let payloads = content_payloads(
                &self.words.read(cx).value(),
                &self.extensions.read(cx).value(),
            );
            if payloads.is_empty() {
                return Err("Add at least one word to try.".to_owned());
            }
            Ok((
                payloads,
                number(&self.concurrency, "Concurrency", 1..=50, cx)?,
            ))
        })();
        match prepared {
            Ok((payloads, concurrency)) => {
                let base = with_slash(&base);
                self.start(
                    json!({
                        "kind": "intruder",
                        "url": format!("{base}{MARKER}"),
                        "method": "GET",
                        "marker": MARKER,
                        "payloads": payloads,
                        "attack": "sniper",
                        "concurrency": concurrency,
                        "label": format!("{PREFIX} content {base}"),
                    }),
                    window,
                    cx,
                )
            }
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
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
                        .child(widgets::label("Start URL", cx))
                        .child(div().flex_1().child(widgets::input(
                            &self.crawl_url,
                            "Start URL",
                            cx,
                        ))),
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
                        .child(
                            Checkbox::new("crawl-spa")
                                .label("Browser (SPA)")
                                .checked(self.spa)
                                .on_click(cx.listener(|view, on: &bool, _, cx| {
                                    view.spa = *on;
                                    cx.notify();
                                })),
                        )
                        .when(self.spa, |el| {
                            el.child(div().w(px(150.)).child(widgets::input(
                                &self.browser,
                                "Browser profile",
                                cx,
                            )))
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
                    .items_start()
                    .child(
                        div()
                            .flex_1()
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
                                        |view: &mut Self, result, window, cx| match result {
                                            Ok(bytes) => {
                                                let text =
                                                    String::from_utf8_lossy(&bytes).into_owned();
                                                view.words.update(cx, |w, cx| {
                                                    w.set_value(text, window, cx)
                                                });
                                            }
                                            Err(e) => view.error = Some(e),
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
        let jobs = self.jobs.iter().map(|job| {
            let id = job.id;
            let crawl = job.kind == "crawl";
            let active = self.job == Some(id);
            let hover = t.list_hover;
            v_flex()
                .id(("discover-job", id as usize))
                .px_3()
                .py_1()
                .gap(px(2.))
                .cursor_pointer()
                .when(active, |el| el.bg(t.list_active))
                .when(!active, |el| el.hover(move |el| el.bg(hover)))
                .child(div().truncate().child(format!(
                    "#{id} {}",
                    job.label.trim_start_matches(PREFIX).trim()
                )))
                .child(
                    div()
                        .typeset(CAPTION)
                        .text_color(t.muted_foreground)
                        .child(format!("{} · {} / {}", job.state, job.done, job.planned)),
                )
                .on_click(
                    cx.listener(move |view, _, window, cx| view.select_job(id, crawl, window, cx)),
                )
        });
        let crawl = self.is_crawl();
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
                                                .child(widgets::label(
                                                    "Double-click a row to open it in Repeater",
                                                    cx,
                                                )),
                                        )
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
}

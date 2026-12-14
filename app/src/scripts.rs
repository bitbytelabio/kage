//! Scripts: run Rhai against the daemon (`exec`), start script jobs, keep named snippets, and
//! the live traffic Hooks and Taps.

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex, h_resizable,
        input::{Editor, EditorState, InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex, v_resizable,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    actions::RunScript,
    events, field, fill,
    grid::{self, Grid, GridRow},
    hooks::{HooksView, code_editor},
    live::Job,
    shared::{self, Debounce, ExecOut, Items, ToolEvent},
    widgets,
};

/// The sub-tabs, in order (the palette lists them as `Scripts › …`).
pub(super) const TAB_NAMES: [&str; 6] =
    ["Exec", "Jobs", "Snippets", "Environments", "Files", "Hooks"];
const TABS: [&str; 6] = TAB_NAMES;
const EXEC: usize = 0;
const JOBS: usize = 1;
const SNIPPETS: usize = 2;
const ENVIRONMENTS: usize = 3;
const FILES: usize = 4;

const KINDS: [&str; 4] = ["exec", "job", "check", "hook"];
const KIND_LABELS: [&str; 4] = ["Exec", "Job", "Scan check", "Hook"];
/// Output kept in the Exec log; older text is dropped first.
const MAX_OUT: usize = 1 << 20;

/// A `snippet.ls` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct SnippetRow {
    name: String,
    kind: String,
    note: String,
    updated: i64,
}

/// A `snippet.get` reply.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Snippet {
    name: String,
    kind: String,
    source: String,
    note: String,
}

/// An `environment.ls` reply.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct EnvList {
    active: String,
    items: Vec<EnvItem>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct EnvItem {
    env: String,
    vars: Vec<EnvVar>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct EnvVar {
    name: String,
    value: String,
}

/// A `file.ls` row.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct HostedFile {
    name: String,
    path: String,
    size: u64,
    lines: Option<u64>,
    modified: i64,
}

/// `text` with `add` appended, the oldest bytes dropped past [`MAX_OUT`] (at a line start).
fn append_capped(text: &mut String, add: &str) {
    text.push_str(add);
    if text.len() > MAX_OUT {
        let mut cut = text.len() - MAX_OUT;
        while !text.is_char_boundary(cut) {
            cut += 1;
        }
        let cut = text[cut..].find('\n').map_or(cut, |n| cut + n + 1);
        text.drain(..cut);
    }
}

/// A limit input: empty (or 0) is the daemon's default; otherwise a positive number.
fn limit<T: std::str::FromStr>(text: &str, name: &str) -> Result<Option<T>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| format!("{name} must be a whole number"))
}

/// `job.start` arguments for a background script job; `0` omits `timeout`/`max_ops` so the
/// daemon default applies instead of clamping to 1.
fn job_start_args(
    source: &str,
    label: &str,
    timeout: &str,
    max_ops: &str,
) -> Result<Value, String> {
    let mut args = json!({"kind": "script", "source": source});
    if !label.trim().is_empty() {
        args["label"] = json!(label.trim());
    }
    if let Some(t) = limit::<u64>(timeout, "Timeout")?.filter(|&t| t > 0) {
        args["timeout"] = json!(t);
    }
    if let Some(ops) = limit::<u64>(max_ops, "Max ops")?.filter(|&n| n > 0) {
        args["max_ops"] = json!(ops);
    }
    Ok(args)
}

pub(super) struct ScriptsView {
    tab: usize,
    // Exec.
    exec_source: Entity<EditorState>,
    exec_out: Entity<EditorState>,
    out: String,
    reset: bool,
    max_ops: Entity<InputState>,
    timeout: Entity<InputState>,
    exec_task: Option<Task<()>>,
    save_name: Entity<InputState>,
    ref_open: bool,
    ref_query: Entity<InputState>,
    ref_out: Entity<EditorState>,
    ref_task: Option<Task<()>>,
    ref_debounce: Debounce,
    // Jobs.
    job_source: Entity<EditorState>,
    job_label: Entity<InputState>,
    job_timeout: Entity<InputState>,
    /// The job's Rhai operation budget (`max_ops`).
    job_max_ops: Entity<InputState>,
    jobs: Vec<Job>,
    job_table: Entity<TableState<Grid>>,
    job: Option<i64>,
    job_detail: Entity<EditorState>,
    job_task: Option<Task<()>>,
    start_job_task: Option<Task<()>>,
    // Snippets.
    snippets: Vec<SnippetRow>,
    snippet_table: Entity<TableState<Grid>>,
    /// The snippet the form shows (`None`: a new one).
    snippet: Option<String>,
    snippet_name: Entity<InputState>,
    snippet_kind: usize,
    snippet_note: Entity<InputState>,
    snippet_source: Entity<EditorState>,
    scan_from: Entity<InputState>,
    scan_host: Entity<InputState>,
    snippet_task: Option<Task<()>>,
    // Environments.
    envs: EnvList,
    env: Option<String>,
    env_new: Entity<InputState>,
    var_name: Entity<InputState>,
    var_value: Entity<InputState>,
    var_table: Entity<TableState<Grid>>,
    env_task: Option<Task<()>>,
    // Files.
    files: Vec<HostedFile>,
    file_table: Entity<TableState<Grid>>,
    file: Option<String>,
    file_name: Entity<InputState>,
    file_text: Entity<EditorState>,
    /// The editor holds a new file (Save writes `file_name`), not a preview.
    file_new: bool,
    files_list_task: Option<Task<()>>,
    file_preview_task: Option<Task<()>>,
    file_pick_task: Option<Task<()>>,
    // Hooks.
    hooks: Entity<HooksView>,
    task: Option<Task<()>>,
    error: Option<String>,
    notice: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for ScriptsView {}

impl ScriptsView {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let job_table = grid::state(
            Grid::new(&[
                ("#", 60.),
                ("Label", 200.),
                ("State", 100.),
                ("Started", 170.),
            ]),
            window,
            cx,
        );
        let snippet_table = grid::state(
            Grid::new(&[
                ("Name", 180.),
                ("Kind", 90.),
                ("Note", 220.),
                ("Updated", 170.),
            ]),
            window,
            cx,
        );
        let readonly = |lang: &'static str, window: &mut Window, cx: &mut Context<Self>| {
            let e = code_editor(lang, window, cx);
            e.update(cx, |e, cx| e.set_value("", window, cx));
            e
        };
        let exec_source = code_editor("rhai", window, cx);
        exec_source.update(cx, |e, cx| {
            e.set_value(
                by_os!(
                    "// ⌘↵ runs; variables and fns persist in this session.\nlet rows = history.ls(#{limit: 5});\nrows\n",
                    "// Ctrl+Enter runs; variables and fns persist in this session.\nlet rows = history.ls(#{limit: 5});\nrows\n"
                ),
                window,
                cx,
            )
        });
        let job_source = code_editor("rhai", window, cx);
        job_source.update(cx, |e, cx| {
            e.set_value(
                "// A background script job (kage job start script).\nprint(\"started\");\n",
                window,
                cx,
            )
        });
        let ref_query = field("Search the API (history.ls, http.send, scan …)", window, cx);
        let view = cx.weak_entity();
        let var_table = grid::state(
            Grid::new(&[("Name", 180.), ("Value", 360.)]).menu(std::rc::Rc::new(
                move |key, menu, _, cx| {
                    let Some(this) = view.upgrade() else {
                        return menu;
                    };
                    let Some(name) = this.read(cx).env_vars().get(key).map(|v| v.name.clone())
                    else {
                        return menu;
                    };
                    let view = view.clone();
                    menu.item(
                        gpui::component::menu::PopupMenuItem::new("Delete")
                            .danger()
                            .on_click(move |_, window, cx| {
                                let _ =
                                    view.update(cx, |v, cx| v.unset_var(name.clone(), window, cx));
                            }),
                    )
                },
            )),
            window,
            cx,
        );
        let file_table = grid::state(
            Grid::new(&[
                ("Name", 200.),
                ("Size", 90.),
                ("Lines", 80.),
                ("Modified", 170.),
            ]),
            window,
            cx,
        );
        let subscriptions = vec![
            cx.subscribe_in(
                &job_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(id) = view.jobs.get(key).map(|j| j.id)
                    {
                        view.job = Some(id);
                        view.load_job(window, cx);
                    }
                },
            ),
            cx.subscribe_in(
                &snippet_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(name) = view.snippets.get(key).map(|s| s.name.clone())
                    {
                        view.open_snippet(name, window, cx);
                    }
                },
            ),
            cx.subscribe_in(
                &var_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(var) = view.env_vars().get(key).cloned()
                    {
                        fill(&view.var_name, var.name, window, cx);
                        fill(&view.var_value, var.value, window, cx);
                    }
                },
            ),
            cx.subscribe_in(
                &file_table,
                window,
                |view, table, e: &TableEvent, window, cx| {
                    if let TableEvent::SelectRow(ix) = e
                        && let Some(key) = table.read(cx).delegate().key(*ix)
                        && let Some(name) = view.files.get(key).map(|f| f.name.clone())
                    {
                        view.preview_file(name, window, cx);
                    }
                },
            ),
            cx.subscribe_in(&ref_query, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::Change) {
                    view.ref_debounce
                        .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                            view.search_ref(window, cx)
                        });
                }
            }),
        ];
        Self {
            tab: EXEC,
            exec_source,
            exec_out: readonly("json", window, cx),
            out: String::new(),
            reset: false,
            max_ops: field("Max ops", window, cx),
            timeout: field("Timeout s", window, cx),
            exec_task: None,
            save_name: field("Snippet name", window, cx),
            ref_open: false,
            ref_query,
            ref_out: readonly("rhai", window, cx),
            ref_task: None,
            ref_debounce: Debounce::default(),
            job_source,
            job_label: field("Label", window, cx),
            job_timeout: field("Timeout s", window, cx),
            job_max_ops: field("Max ops", window, cx),
            jobs: Vec::new(),
            job_table,
            job: None,
            job_detail: readonly("json", window, cx),
            job_task: None,
            start_job_task: None,
            snippets: Vec::new(),
            snippet_table,
            snippet: None,
            snippet_name: field("Name", window, cx),
            snippet_kind: 0,
            snippet_note: field("Note", window, cx),
            snippet_source: code_editor("rhai", window, cx),
            scan_from: field("Exchange id or handle", window, cx),
            scan_host: field("Host (optional)", window, cx),
            snippet_task: None,
            envs: EnvList::default(),
            env: None,
            env_new: field("New environment", window, cx),
            var_name: field("Name", window, cx),
            var_value: field("Value", window, cx),
            var_table,
            env_task: None,
            files: Vec::new(),
            file_table,
            file: None,
            file_name: field("users.txt", window, cx),
            file_text: readonly("text", window, cx),
            file_new: false,
            files_list_task: None,
            file_preview_task: None,
            file_pick_task: None,
            hooks: cx.new(|cx| HooksView::new(window, cx)),
            task: None,
            error: None,
            notice: None,
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_snippets(window, cx);
        self.refresh_envs(window, cx);
        self.refresh_files(window, cx);
        self.hooks.update(cx, |v, cx| v.ready(window, cx));
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.exec_task = None;
        self.job_task = None;
        self.start_job_task = None;
        self.snippet_task = None;
        self.ref_task = None;
        self.task = None;
        self.ref_debounce.cancel();
        self.out.clear();
        self.exec_out
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.jobs.clear();
        self.job = None;
        self.job_detail
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.snippets.clear();
        self.snippet = None;
        self.envs = EnvList::default();
        self.env = None;
        self.env_task = None;
        self.files.clear();
        self.file = None;
        self.file_new = false;
        self.files_list_task = None;
        self.file_preview_task = None;
        self.file_pick_task = None;
        self.file_text
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.error = None;
        self.notice = None;
        self.update_tables(cx);
        self.hooks.update(cx, |v, cx| v.reset(window, cx));
    }

    /// A tap matched or changed: the Hooks tab lists taps again.
    pub(super) fn taps_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.hooks.update(cx, |h, cx| h.taps_changed(window, cx));
    }

    /// Shows sub-tab `tab` (`Scripts › Exec`, `› Snippets`, … from the palette).
    pub(super) fn select(&mut self, tab: usize, cx: &mut Context<Self>) {
        self.tab = tab.min(TABS.len() - 1);
        cx.notify();
    }

    /// A sub-tab clicked: its list reloads (the CLI or an agent may have changed it), and the
    /// last notice goes.
    fn show_tab(&mut self, tab: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.notice = None;
        match tab {
            SNIPPETS => self.refresh_snippets(window, cx),
            ENVIRONMENTS => self.refresh_envs(window, cx),
            FILES => self.refresh_files(window, cx),
            _ => (),
        }
        self.select(tab, cx);
    }

    /// The job list changed: the Jobs tab lists the script jobs.
    pub(super) fn jobs(&mut self, jobs: &[Job], window: &mut Window, cx: &mut Context<Self>) {
        let scripts: Vec<Job> = jobs
            .iter()
            .filter(|j| j.kind == "script")
            .cloned()
            .collect();
        let changed = self.job.is_some_and(|id| {
            scripts.iter().find(|j| j.id == id) != self.jobs.iter().find(|j| j.id == id)
        });
        self.jobs = scripts;
        self.update_tables(cx);
        if changed {
            self.load_job(window, cx);
        }
    }

    fn update_tables(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .jobs
            .iter()
            .enumerate()
            .map(|(i, j)| {
                GridRow::new(
                    i,
                    [
                        j.id.to_string(),
                        j.label.clone(),
                        j.state.clone(),
                        events::local_time(j.created, "%H:%M:%S %-d %b %Y"),
                    ],
                )
                .sort_key(0, j.id)
                .sort_key(3, j.created)
            })
            .collect();
        let selected = self
            .job
            .and_then(|id| self.jobs.iter().position(|j| j.id == id));
        self.job_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|k| t.delegate().index_of(k)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        let rows: Vec<GridRow> = self
            .snippets
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let kind = KINDS
                    .iter()
                    .position(|k| *k == s.kind)
                    .map_or(s.kind.as_str(), |k| KIND_LABELS[k]);
                GridRow::new(
                    i,
                    [
                        s.name.clone(),
                        kind.to_owned(),
                        s.note.clone(),
                        events::local_time(s.updated, "%H:%M:%S %-d %b %Y"),
                    ],
                )
                .sort_key(3, s.updated)
            })
            .collect();
        let selected = self
            .snippet
            .as_ref()
            .and_then(|n| self.snippets.iter().position(|s| &s.name == n));
        self.snippet_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|k| t.delegate().index_of(k)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        let rows: Vec<GridRow> = self
            .env_vars()
            .iter()
            .enumerate()
            .map(|(i, v)| GridRow::new(i, [v.name.clone(), v.value.clone()]))
            .collect();
        self.var_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            cx.notify();
        });
        let rows: Vec<GridRow> = self
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                GridRow::new(
                    i,
                    [
                        f.name.clone(),
                        f.size.to_string(),
                        f.lines.map(|l| l.to_string()).unwrap_or_default(),
                        events::local_time(f.modified, "%H:%M:%S %-d %b %Y"),
                    ],
                )
                .sort_key(1, i64::try_from(f.size).unwrap_or(i64::MAX))
                .sort_key(
                    2,
                    f.lines.map_or(-1, |l| i64::try_from(l).unwrap_or(i64::MAX)),
                )
                .sort_key(3, f.modified)
            })
            .collect();
        let selected = self
            .file
            .as_ref()
            .and_then(|n| self.files.iter().position(|f| &f.name == n));
        self.file_table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match selected.and_then(|k| t.delegate().index_of(k)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    // ---- Environments

    /// The selected environment's variables.
    fn env_vars(&self) -> &[EnvVar] {
        self.env
            .as_ref()
            .and_then(|e| self.envs.items.iter().find(|i| &i.env == e))
            .map_or(&[], |i| i.vars.as_slice())
    }

    /// An `environment` event: another client changed the environments.
    pub(super) fn environments_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_envs(window, cx);
    }

    fn refresh_envs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.env_task = Some(shared::request(
            window,
            cx,
            false,
            "environment.ls",
            json!({}),
            |view: &mut Self, result: Result<EnvList, String>, _, cx| {
                view.env_task = None;
                match result {
                    Ok(list) => {
                        view.envs = list;
                        if view
                            .env
                            .as_ref()
                            .is_none_or(|e| view.envs.items.iter().all(|i| &i.env != e))
                        {
                            view.env = view
                                .envs
                                .items
                                .iter()
                                .find(|i| i.env == view.envs.active)
                                .or(view.envs.items.first())
                                .map(|i| i.env.clone());
                        }
                    }
                    Err(e) => view.error = Some(e),
                }
                view.update_tables(cx);
            },
        ));
    }

    /// Runs an environment change in the read-write session, then reloads.
    fn env_mutate(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => view.refresh_envs(window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn add_env(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let env = self.env_new.read(cx).value().trim().to_owned();
        if env.is_empty() {
            return;
        }
        // An environment exists once it holds a variable: start it with an empty `base`.
        fill(&self.env_new, "", window, cx);
        self.env = Some(env.clone());
        self.env_mutate(
            "environment.set",
            json!({"env": env, "name": "base", "value": ""}),
            window,
            cx,
        );
    }

    fn save_var(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(env) = self.env.clone() else {
            self.error = Some("Create or pick an environment first.".to_owned());
            cx.notify();
            return;
        };
        let name = self.var_name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.error = Some("Enter a variable name.".to_owned());
            cx.notify();
            return;
        }
        let value = self.var_value.read(cx).value().to_string();
        self.env_mutate(
            "environment.set",
            json!({"env": env, "name": name, "value": value}),
            window,
            cx,
        );
    }

    fn unset_var(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(env) = self.env.clone() {
            self.env_mutate(
                "environment.unset",
                json!({"env": env, "name": name}),
                window,
                cx,
            );
        }
    }

    // ---- Files

    fn refresh_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.files_list_task = Some(shared::request(
            window,
            cx,
            false,
            "file.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<HostedFile>, String>, _, cx| {
                view.files_list_task = None;
                match result {
                    Ok(list) => view.files = list.items,
                    Err(e) => view.error = Some(e),
                }
                view.update_tables(cx);
            },
        ));
    }

    fn preview_file(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.file = Some(name.clone());
        self.file_new = false;
        fill(&self.file_name, name.clone(), window, cx);
        let expected = name.clone();
        self.file_preview_task = Some(shared::request(
            window,
            cx,
            false,
            "file.get",
            json!({"name": name, "limit": 200}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.file_preview_task = None;
                if view.file.as_deref() != Some(expected.as_str()) {
                    return;
                }
                let text = match result {
                    Ok(v) => {
                        let mut text: String = v["lines"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("\n");
                        let total = v["total"].as_u64().unwrap_or(0);
                        if total > 200 {
                            text.push_str(&format!("\n… {} more lines", total - 200));
                        }
                        text
                    }
                    Err(e) => e,
                };
                view.file_text
                    .update(cx, |e, cx| e.set_value(text, window, cx));
            },
        ));
        cx.notify();
    }

    fn new_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file = None;
        self.file_new = true;
        self.file_preview_task = None;
        fill(&self.file_name, "", window, cx);
        self.file_text
            .update(cx, |e, cx| e.set_value("", window, cx));
        self.update_tables(cx);
    }

    fn save_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = shared::hosted_name(self.file_name.read(cx).value().trim());
        if name.is_empty() {
            self.error = Some("Enter a file name.".to_owned());
            cx.notify();
            return;
        }
        let content = self.file_text.read(cx).value().to_string();
        self.file_done(
            shared::request(
                window,
                cx,
                true,
                "file.put",
                json!({"name": name, "content": content}),
                Self::file_saved,
            ),
            cx,
        );
    }

    fn upload_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file_pick_task = Some(shared::pick_path(
            window,
            cx,
            "Upload",
            |view: &mut Self, path, window, cx| {
                view.file_pick_task = None;
                let Some(path) = path else {
                    return;
                };
                let task = shared::upload_hosted(window, cx, path, Self::file_saved);
                view.file_done(task, cx);
            },
        ));
    }

    fn file_done(&mut self, task: Task<()>, cx: &mut Context<Self>) {
        self.error = None;
        self.task = Some(task);
        cx.notify();
    }

    fn file_saved(
        view: &mut Self,
        result: Result<Value, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        view.task = None;
        match result {
            Ok(v) => {
                view.file_new = false;
                view.notice = Some(format!("Saved {}.", v["path"].as_str().unwrap_or_default()));
                if let Some(name) = v["name"].as_str() {
                    view.preview_file(name.to_owned(), window, cx);
                }
                view.refresh_files(window, cx);
            }
            Err(e) => view.error = Some(e),
        }
    }

    fn delete_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.file.clone() else {
            return;
        };
        self.file_done(
            shared::request(
                window,
                cx,
                true,
                "file.rm",
                json!({"name": name}),
                |view: &mut Self, result: Result<Value, String>, window, cx| {
                    view.task = None;
                    match result {
                        Ok(_) => {
                            view.file = None;
                            view.file_preview_task = None;
                            view.file_text
                                .update(cx, |e, cx| e.set_value("", window, cx));
                            view.refresh_files(window, cx);
                        }
                        Err(e) => view.error = Some(e),
                    }
                },
            ),
            cx,
        );
    }

    // ---- Exec

    fn run(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.exec_task.is_some() {
            return;
        }
        let (max_ops, timeout) = match (
            limit::<u64>(&self.max_ops.read(cx).value(), "Max ops"),
            limit::<u32>(&self.timeout.read(cx).value(), "Timeout"),
        ) {
            (Ok(m), Ok(t)) => (m.unwrap_or(0), t.unwrap_or(0)),
            (Err(e), _) | (_, Err(e)) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        let source = self.exec_source.read(cx).value().to_string();
        if source.trim().is_empty() {
            return;
        }
        self.error = None;
        if !self.out.is_empty() {
            self.out.push('\n');
        }
        append_capped(
            &mut self.out,
            &format!("── {} ──\n", events::local_time(chrono_now(), "%H:%M:%S")),
        );
        self.show_out(window, cx);
        self.exec_task = Some(shared::exec_stream(
            window,
            cx,
            source,
            self.reset,
            max_ops,
            timeout,
            |view: &mut Self, out, window, cx| {
                let line = match out {
                    Some(ExecOut::Print(p)) => p,
                    Some(ExecOut::Result(json)) => serde_json::from_str::<Value>(&json)
                        .ok()
                        .filter(|v| !v.is_null())
                        .map(|v| serde_json::to_string_pretty(&v).unwrap_or(json))
                        .unwrap_or_default(),
                    Some(ExecOut::Error(e)) => e,
                    None => {
                        view.exec_task = None;
                        return;
                    }
                };
                if !line.is_empty() {
                    append_capped(&mut view.out, &line);
                    view.out.push('\n');
                    view.show_out(window, cx);
                }
            },
        ));
        cx.notify();
    }

    fn cancel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.exec_task.take().is_some() {
            append_capped(&mut self.out, "cancelled\n");
            self.show_out(window, cx);
        }
        cx.notify();
    }

    fn show_out(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.out.clone();
        self.exec_out
            .update(cx, |e, cx| e.set_value(text, window, cx));
    }

    fn search_ref(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query = self.ref_query.read(cx).value().trim().to_owned();
        if query.is_empty() {
            return;
        }
        self.ref_task = Some(shared::spawn(
            window,
            cx,
            move |api| shared::ref_text(api, query, 20),
            |view: &mut Self, result: Result<String, String>, window, cx| {
                view.ref_task = None;
                let text = result.unwrap_or_else(|e| format!("// {e}"));
                view.ref_out
                    .update(cx, |e, cx| e.set_value(text, window, cx));
            },
        ));
    }

    fn save_exec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.save_name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.error = Some("Enter a snippet name.".to_owned());
            cx.notify();
            return;
        }
        let source = self.exec_source.read(cx).value().to_string();
        self.save_snippet_args(
            json!({"name": name, "source": source, "kind": "exec"}),
            window,
            cx,
        );
    }

    // ---- Jobs

    fn start_job(
        &mut self,
        source: String,
        label: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let args = match job_start_args(
            &source,
            &label,
            &self.job_timeout.read(cx).value(),
            &self.job_max_ops.read(cx).value(),
        ) {
            Ok(args) => args,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        self.error = None;
        self.start_job_task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.start_job_task = None;
                match result {
                    Ok(v) => {
                        view.job = v["job"]
                            .as_str()
                            .and_then(|h| h.rsplit('/').next())
                            .and_then(|id| id.parse().ok());
                        view.tab = JOBS;
                        view.load_job(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn load_job(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.job else {
            return;
        };
        self.job_task = Some(shared::request(
            window,
            cx,
            false,
            "job.show",
            json!({"job": id.to_string()}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.job_task = None;
                let text = match result {
                    Ok(v) => {
                        let mut out = String::new();
                        if let Some(e) = v["error"].as_str().filter(|e| !e.is_empty()) {
                            out.push_str(&format!("error: {e}\n"));
                        }
                        let r = &v["result"];
                        for p in r["prints"].as_array().into_iter().flatten() {
                            out.push_str(p.as_str().unwrap_or_default());
                            out.push('\n');
                        }
                        if !r["value"].is_null() {
                            out.push_str(
                                &serde_json::to_string_pretty(&r["value"]).unwrap_or_default(),
                            );
                        }
                        out
                    }
                    Err(e) => e,
                };
                view.job_detail
                    .update(cx, |e, cx| e.set_value(text, window, cx));
            },
        ));
    }

    fn job_op(&mut self, f: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.job else {
            return;
        };
        self.task = Some(shared::request(
            window,
            cx,
            true,
            f,
            json!({"job": id.to_string()}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(v) if v["job"].is_string() => {
                        view.job = v["job"]
                            .as_str()
                            .and_then(|h| h.rsplit('/').next())
                            .and_then(|id| id.parse().ok())
                            .or(view.job);
                        view.load_job(window, cx);
                    }
                    Ok(_) => view.load_job(window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    // ---- Snippets

    fn refresh_snippets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.snippet_task = Some(shared::request(
            window,
            cx,
            false,
            "snippet.ls",
            json!({}),
            |view: &mut Self, result: Result<Items<SnippetRow>, String>, _, cx| {
                view.snippet_task = None;
                match result {
                    Ok(list) => view.snippets = list.items,
                    Err(e) => view.error = Some(e),
                }
                view.update_tables(cx);
            },
        ));
    }

    fn open_snippet(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.snippet.as_ref() == Some(&name) {
            return;
        }
        self.snippet_task = Some(shared::request(
            window,
            cx,
            false,
            "snippet.get",
            json!({"name": name}),
            |view: &mut Self, result: Result<Snippet, String>, window, cx| {
                view.snippet_task = None;
                match result {
                    Ok(s) => view.show_snippet(Some(s), window, cx),
                    Err(e) => view.error = Some(e),
                }
            },
        ));
    }

    /// Fills the form with `s` (a blank one for `None`).
    fn show_snippet(&mut self, s: Option<Snippet>, window: &mut Window, cx: &mut Context<Self>) {
        let s = s.unwrap_or_else(|| Snippet {
            kind: "exec".to_owned(),
            ..Snippet::default()
        });
        self.snippet = (!s.name.is_empty()).then(|| s.name.clone());
        self.snippet_kind = KINDS.iter().position(|k| *k == s.kind).unwrap_or(0);
        fill(&self.snippet_name, s.name, window, cx);
        fill(&self.snippet_note, s.note, window, cx);
        self.snippet_source
            .update(cx, |e, cx| e.set_value(s.source, window, cx));
        self.update_tables(cx);
    }

    fn save_snippet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.snippet_name.read(cx).value().trim().to_owned();
        if name.is_empty() {
            self.error = Some("Enter a snippet name.".to_owned());
            cx.notify();
            return;
        }
        let args = json!({
            "name": name,
            "kind": KINDS[self.snippet_kind],
            "note": self.snippet_note.read(cx).value().to_string(),
            "source": self.snippet_source.read(cx).value().to_string(),
        });
        self.snippet = Some(name);
        self.save_snippet_args(args, window, cx);
    }

    fn save_snippet_args(&mut self, args: Value, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        let name = args["name"].as_str().unwrap_or_default().to_owned();
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "snippet.save",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => {
                        view.notice = Some(format!("Saved snippet {name}."));
                        view.refresh_snippets(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn delete_snippet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.snippet.clone() else {
            return;
        };
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "snippet.rm",
            json!({"name": name}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => {
                        view.show_snippet(None, window, cx);
                        view.refresh_snippets(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn snippet_to_exec(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let source = self.snippet_source.read(cx).value().to_string();
        self.exec_source
            .update(cx, |e, cx| e.set_value(source, window, cx));
        let name = self.snippet_name.read(cx).value().to_string();
        fill(&self.save_name, name, window, cx);
        self.tab = EXEC;
        cx.notify();
    }

    fn snippet_as_job(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let source = self.snippet_source.read(cx).value().to_string();
        let label = self.snippet_name.read(cx).value().to_string();
        self.job_source
            .update(cx, |e, cx| e.set_value(source.clone(), window, cx));
        fill(&self.job_label, label.clone(), window, cx);
        self.start_job(source, label, window, cx);
    }

    fn run_scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let from = self.scan_from.read(cx).value().trim().to_owned();
        let host = self.scan_host.read(cx).value().trim().to_owned();
        if from.is_empty() && host.is_empty() {
            self.error = Some("Enter an exchange id or a host to scan.".to_owned());
            cx.notify();
            return;
        }
        let mut args = json!({
            "kind": "scan",
            "source": self.snippet_source.read(cx).value().to_string(),
            "label": self.snippet_name.read(cx).value().trim(),
        });
        if !from.is_empty() {
            args["from"] = json!(from);
        }
        if !host.is_empty() {
            args["host"] = json!(host);
        }
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.task = None;
                match result {
                    Ok(v) => {
                        view.notice = Some(format!(
                            "Scan started: {} (Dashboard shows its progress).",
                            v["job"].as_str().unwrap_or_default()
                        ))
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    // ---- Render

    fn exec_pane(&self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let running = self.exec_task.is_some();
        let size = window.viewport_size();
        let editors = v_resizable("scripts-exec")
            .child(
                resizable_panel().size(size.height * 0.45).child(
                    Editor::new(&self.exec_source)
                        .bordered(false)
                        .aria_label("Rhai source")
                        .h(relative(1.)),
                ),
            )
            .child(
                resizable_panel().child(
                    div().size_full().border_t_1().border_color(t.border).child(
                        Editor::new(&self.exec_out)
                            .bordered(false)
                            .readonly(true)
                            .aria_label("Exec output")
                            .h(relative(1.)),
                    ),
                ),
            );
        let body = if self.ref_open {
            h_resizable("scripts-exec-ref")
                .child(resizable_panel().child(editors))
                .child(
                    resizable_panel().size(size.width * 0.3).child(
                        v_flex()
                            .size_full()
                            .border_l_1()
                            .border_color(t.border)
                            .child(
                                div().p_2().child(
                                    widgets::input(&self.ref_query, "API reference search", cx)
                                        .cleanable(true),
                                ),
                            )
                            .child(
                                div().flex_1().min_h_0().child(
                                    Editor::new(&self.ref_out)
                                        .bordered(false)
                                        .readonly(true)
                                        .aria_label("API reference")
                                        .h(relative(1.)),
                                ),
                            ),
                    ),
                )
                .into_any_element()
        } else {
            editors.into_any_element()
        };
        v_flex()
            .size_full()
            .key_context("KageScripts")
            .on_action(cx.listener(|view, _: &RunScript, window, cx| view.run(window, cx)))
            .child(
                widgets::toolbar(cx)
                    .child(
                        widgets::button("exec-run", "Run", cx)
                            .primary()
                            .loading(running)
                            .disabled(running)
                            .tooltip(by_os!("Run (⌘↵)", "Run (Ctrl+Enter)"))
                            .on_click(cx.listener(|view, _, window, cx| view.run(window, cx))),
                    )
                    .child(
                        widgets::button("exec-cancel", "Cancel", cx)
                            .ghost()
                            .disabled(!running)
                            .on_click(cx.listener(|view, _, window, cx| view.cancel(window, cx))),
                    )
                    .child(
                        widgets::button("exec-scan", "Run as scan check…", cx)
                            .ghost()
                            .tooltip(
                                "Open New scan with this script as an inline check (fn check(ex))",
                            )
                            .on_click(cx.listener(|view, _, _, cx| {
                                let source = view.exec_source.read(cx).value().to_string();
                                cx.emit(ToolEvent::Scan(Box::new(
                                    super::scan_launch::ScanTarget {
                                        source: Some(source),
                                        ..Default::default()
                                    },
                                )));
                            })),
                    )
                    .child(
                        Checkbox::new("exec-reset")
                            .label("Reset session state")
                            .checked(self.reset)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.reset = *on;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .w(px(110.))
                            .child(widgets::input(&self.max_ops, "Max ops", cx)),
                    )
                    .child(div().w(px(100.)).child(widgets::input(
                        &self.timeout,
                        "Timeout seconds",
                        cx,
                    )))
                    .child(
                        widgets::button("exec-clear", "Clear output", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.out.clear();
                                view.show_out(window, cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(div().w(px(160.)).child(widgets::input(
                        &self.save_name,
                        "Snippet name",
                        cx,
                    )))
                    .child(
                        widgets::button("exec-save", "Save as snippet", cx)
                            .ghost()
                            .disabled(self.task.is_some())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.save_exec(window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("exec-ref", "Reference", cx)
                            .ghost()
                            .when(self.ref_open, |b| b.primary())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.ref_open = !view.ref_open;
                                if view.ref_open {
                                    view.ref_query.update(cx, |q, cx| q.focus(window, cx));
                                }
                                cx.notify();
                            })),
                    ),
            )
            .child(div().flex_1().min_h_0().child(body))
    }

    fn jobs_pane(&self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let size = window.viewport_size();
        let busy = self.start_job_task.is_some() || self.task.is_some();
        let state = self
            .job
            .and_then(|id| self.jobs.iter().find(|j| j.id == id))
            .map(|j| j.state.clone())
            .unwrap_or_default();
        let running = matches!(state.as_str(), "running" | "paused");
        let left = v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(
                        div()
                            .w(px(180.))
                            .child(widgets::input(&self.job_label, "Label", cx)),
                    )
                    .child(div().w(px(100.)).child(widgets::input(
                        &self.job_timeout,
                        "Timeout seconds",
                        cx,
                    )))
                    .child(div().w(px(110.)).child(widgets::input(
                        &self.job_max_ops,
                        "Max ops",
                        cx,
                    )))
                    .child(div().flex_1())
                    .child(
                        widgets::button("job-start", "Start job", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| {
                                let source = view.job_source.read(cx).value().to_string();
                                let label = view.job_label.read(cx).value().to_string();
                                view.start_job(source, label, window, cx);
                            })),
                    ),
            )
            .child(
                div().flex_1().min_h_0().child(
                    Editor::new(&self.job_source)
                        .bordered(false)
                        .aria_label("Script job source")
                        .h(relative(1.)),
                ),
            );
        let table = if self.jobs.is_empty() {
            widgets::empty(
                "No script jobs yet",
                "Start one here or with kage job start script --source @job.rhai.",
                cx,
            )
            .into_any_element()
        } else {
            grid::table(&self.job_table, cx)
                .accessibility_label("Script jobs")
                .into_any_element()
        };
        let right = v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .child(
                widgets::toolbar(cx)
                    .child(widgets::label(
                        self.job.map_or_else(
                            || "No job selected".to_owned(),
                            |id| format!("Job #{id} · {state}"),
                        ),
                        cx,
                    ))
                    .child(div().flex_1())
                    .child(
                        widgets::button("job-cancel", "Cancel", cx)
                            .ghost()
                            .disabled(!running || busy)
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.job_op("job.cancel", window, cx)
                            })),
                    )
                    .child(
                        widgets::button("job-restart", "Restart", cx)
                            .ghost()
                            .disabled(self.job.is_none() || running || busy)
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.job_op("job.restart", window, cx)
                            })),
                    ),
            )
            .child(
                div().flex_1().min_h_0().child(
                    v_resizable("scripts-jobs-right")
                        .child(resizable_panel().size(size.height * 0.3).child(table))
                        .child(
                            resizable_panel().child(
                                div().size_full().border_t_1().border_color(t.border).child(
                                    Editor::new(&self.job_detail)
                                        .bordered(false)
                                        .readonly(true)
                                        .aria_label("Job result")
                                        .h(relative(1.)),
                                ),
                            ),
                        ),
                ),
            );
        div().size_full().child(
            h_resizable("scripts-jobs")
                .child(resizable_panel().size(size.width * 0.45).child(left))
                .child(resizable_panel().child(right)),
        )
    }

    fn snippets_pane(&self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let size = window.viewport_size();
        let busy = self.task.is_some();
        let table = if self.snippets.is_empty() {
            widgets::empty(
                "No snippets yet",
                "Save Rhai here, from Exec, or with kage snippet save NAME @file.rhai.",
                cx,
            )
            .into_any_element()
        } else {
            grid::table(&self.snippet_table, cx)
                .accessibility_label("Snippets")
                .into_any_element()
        };
        let left = v_flex()
            .size_full()
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading("Snippets", cx))
                    .child(div().flex_1())
                    .child(widgets::button("snippet-new", "New", cx).ghost().on_click(
                        cx.listener(|view, _, window, cx| view.show_snippet(None, window, cx)),
                    )),
            )
            .child(div().flex_1().min_h_0().child(table));
        let check = self.snippet_kind == 2;
        let form = v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .child(
                widgets::toolbar(cx)
                    .child(
                        div()
                            .w(px(180.))
                            .child(widgets::input(&self.snippet_name, "Name", cx)),
                    )
                    .child(widgets::choice(
                        "snippet-kind",
                        &KIND_LABELS,
                        self.snippet_kind,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.snippet_kind = i;
                            cx.notify();
                        },
                    ))
                    .child(div().flex_1().min_w(px(120.)).child(widgets::input(
                        &self.snippet_note,
                        "Note",
                        cx,
                    ))),
            )
            .child(
                div().flex_1().min_h_0().child(
                    Editor::new(&self.snippet_source)
                        .bordered(false)
                        .aria_label("Snippet source")
                        .h(relative(1.)),
                ),
            )
            .when(check, |el| {
                el.child(
                    widgets::toolbar(cx)
                        .border_t_1()
                        .border_color(t.border)
                        .child(widgets::label("Run this check on", cx))
                        .child(div().w(px(200.)).child(widgets::input(
                            &self.scan_from,
                            "Exchange id or handle",
                            cx,
                        )))
                        .child(
                            div()
                                .w(px(160.))
                                .child(widgets::input(&self.scan_host, "Host", cx)),
                        )
                        .child(
                            widgets::button("snippet-scan", "Run scan", cx)
                                .disabled(busy)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.run_scan(window, cx)),
                                ),
                        ),
                )
            })
            .child(
                widgets::toolbar(cx)
                    .border_t_1()
                    .border_color(t.border)
                    .child(
                        widgets::button("snippet-save", "Save", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.save_snippet(window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("snippet-delete", "Delete", cx)
                            .ghost()
                            .disabled(busy || self.snippet.is_none())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.delete_snippet(window, cx)),
                            ),
                    )
                    .child(div().flex_1())
                    .child(
                        widgets::button("snippet-exec", "Open in Exec", cx)
                            .ghost()
                            .on_click(
                                cx.listener(|view, _, window, cx| view.snippet_to_exec(window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("snippet-job", "Run as job", cx)
                            .ghost()
                            .disabled(busy || self.start_job_task.is_some())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.snippet_as_job(window, cx)),
                            ),
                    ),
            );
        div().size_full().child(
            h_resizable("scripts-snippets")
                .child(resizable_panel().size(size.width * 0.35).child(left))
                .child(resizable_panel().child(form)),
        )
    }
}

impl ScriptsView {
    fn environments_pane(&self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let size = window.viewport_size();
        let busy = self.task.is_some();
        let active = self.envs.active.clone();
        let hover = t.list_hover;
        let rows = self.envs.items.iter().map(|item| {
            let env = item.env.clone();
            let selected = self.env.as_ref() == Some(&env);
            let use_env = env.clone();
            h_flex()
                .id(SharedString::from(format!("env-{env}")))
                .h(widgets::metrics(cx).row + px(4.))
                .px_2()
                .gap_2()
                .rounded(px(6.))
                .when(selected, |el| el.bg(t.list_active))
                .when(!selected, |el| el.hover(move |el| el.bg(hover)))
                .child(
                    gpui::component::radio::Radio::new(SharedString::from(format!(
                        "env-use-{env}"
                    )))
                    .checked(active == env)
                    .tooltip("Active: {{env:NAME}} reads it")
                    .on_click(cx.listener(
                        move |view, on: &bool, window, cx| {
                            let target = if *on { use_env.clone() } else { String::new() };
                            view.env_mutate("environment.use", json!({"env": target}), window, cx);
                        },
                    )),
                )
                .child(div().flex_1().min_w_0().truncate().child(env.clone()))
                .child(widgets::label(item.vars.len().to_string(), cx))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.env = Some(env.clone());
                    view.update_tables(cx);
                }))
        });
        let left = v_flex()
            .size_full()
            .child(widgets::toolbar(cx).child(widgets::heading("Environments", cx)))
            .child(
                v_flex()
                    .id("env-list")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px_2()
                    .gap_1()
                    .children(rows)
                    .when(self.envs.items.is_empty(), |el| {
                        el.child(widgets::label("No environments yet.", cx))
                    }),
            )
            .child(
                widgets::toolbar(cx)
                    .border_t_1()
                    .border_color(t.border)
                    .child(div().flex_1().child(widgets::input(
                        &self.env_new,
                        "New environment",
                        cx,
                    )))
                    .child(
                        widgets::button("env-add", "Add", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.add_env(window, cx))),
                    ),
            );
        let env = self.env.clone();
        let right = v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .child(
                widgets::toolbar(cx)
                    .child(widgets::heading(env.clone().unwrap_or_else(|| "No environment".to_owned()), cx))
                    .child(widgets::help_text(
                        "env-help",
                        "Environment variables",
                        "Use {{env:NAME}} (active environment) or {{env:ENV/NAME}} in any request you send.",
                    ))
                    .child(div().flex_1())
                    .child(
                        widgets::button("env-delete", "Delete environment", cx)
                            .ghost()
                            .disabled(busy || env.is_none())
                            .on_click(cx.listener(|view, _, window, cx| {
                                if let Some(env) = view.env.take() {
                                    view.env_mutate("environment.rm", json!({"env": env}), window, cx);
                                }
                            })),
                    ),
            )
            .child(div().flex_1().min_h_0().child(
                grid::table(&self.var_table, cx).accessibility_label("Environment variables"),
            ))
            .child(
                widgets::toolbar(cx)
                    .border_t_1()
                    .border_color(t.border)
                    .child(div().w(px(180.)).child(widgets::input(&self.var_name, "Name", cx)))
                    .child(div().flex_1().child(widgets::input(&self.var_value, "Value", cx)))
                    .child(
                        widgets::button("var-save", "Save", cx)
                            .primary()
                            .disabled(busy || env.is_none())
                            .on_click(cx.listener(|view, _, window, cx| view.save_var(window, cx))),
                    ),
            );
        div().size_full().child(
            h_resizable("scripts-envs")
                .child(resizable_panel().size(size.width * 0.25).child(left))
                .child(resizable_panel().child(right)),
        )
    }

    fn files_pane(&self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let size = window.viewport_size();
        let busy = self.task.is_some();
        let path = self
            .file
            .as_ref()
            .and_then(|n| self.files.iter().find(|f| &f.name == n))
            .map(|f| f.path.clone());
        let table = if self.files.is_empty() {
            widgets::empty(
                "No hosted files yet",
                "Upload wordlists here or with kage file put NAME --content @local.txt; Intruder's Runtime file payloads read them.",
                cx,
            )
            .into_any_element()
        } else {
            grid::table(&self.file_table, cx)
                .accessibility_label("Hosted files")
                .into_any_element()
        };
        let left =
            v_flex()
                .size_full()
                .child(
                    widgets::toolbar(cx)
                        .child(widgets::heading("Hosted files", cx))
                        .child(div().flex_1())
                        .child(
                            widgets::button("file-upload", "Upload…", cx)
                                .disabled(busy)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.upload_file(window, cx)),
                                ),
                        )
                        .child(widgets::button("file-new", "New", cx).ghost().on_click(
                            cx.listener(|view, _, window, cx| view.new_file(window, cx)),
                        )),
                )
                .child(div().flex_1().min_h_0().child(table));
        let right = v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .child(
                widgets::toolbar(cx)
                    .child(div().w(px(200.)).child(widgets::input(
                        &self.file_name,
                        "File name",
                        cx,
                    )))
                    .when(self.file_new, |el| {
                        el.child(
                            widgets::button("file-save", "Save", cx)
                                .primary()
                                .disabled(busy)
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.save_file(window, cx)),
                                ),
                        )
                    })
                    .child(div().flex_1())
                    .child(
                        widgets::button("file-copy", "Copy path", cx)
                            .ghost()
                            .disabled(path.is_none())
                            .on_click(cx.listener(move |_, _, _, cx| {
                                if let Some(p) = path.clone() {
                                    cx.write_to_clipboard(ClipboardItem::new_string(p));
                                }
                            })),
                    )
                    .child(
                        widgets::button("file-delete", "Delete", cx)
                            .ghost()
                            .disabled(busy || self.file.is_none())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.delete_file(window, cx)),
                            ),
                    ),
            )
            .child(
                div().flex_1().min_h_0().child(
                    Editor::new(&self.file_text)
                        .bordered(false)
                        .readonly(!self.file_new)
                        .aria_label("File preview")
                        .h(relative(1.)),
                ),
            );
        div().size_full().child(
            h_resizable("scripts-files")
                .child(resizable_panel().size(size.width * 0.4).child(left))
                .child(resizable_panel().child(right)),
        )
    }
}

/// Unix seconds now.
fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl Render for ScriptsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (danger, success) = (cx.theme().danger, cx.theme().success);
        let labels: Vec<SharedString> = TABS.iter().map(|&l| l.into()).collect();
        let body = match self.tab {
            EXEC => self.exec_pane(window, cx).into_any_element(),
            JOBS => self.jobs_pane(window, cx).into_any_element(),
            SNIPPETS => self.snippets_pane(window, cx).into_any_element(),
            ENVIRONMENTS => self.environments_pane(window, cx).into_any_element(),
            FILES => self.files_pane(window, cx).into_any_element(),
            _ => div()
                .size_full()
                .child(self.hooks.clone())
                .into_any_element(),
        };
        widgets::island(cx)
            .child(widgets::toolbar(cx).child(widgets::tabs(
                "scripts-tab",
                &labels,
                self.tab,
                true,
                cx,
                |view: &mut Self, i, window, cx| view.show_tab(i, window, cx),
            )))
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, danger))
            })
            .when_some(
                self.notice.clone().filter(|_| self.error.is_none()),
                |el, n| el.child(widgets::banner(n, success)),
            )
            .child(div().flex_1().min_h_0().child(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn output_keeps_the_newest_lines_under_the_cap() {
        let mut out = String::new();
        let line = format!("{}\n", "x".repeat(1023));
        for _ in 0..(MAX_OUT / 1024 + 10) {
            append_capped(&mut out, &line);
        }
        assert!(
            out.len() <= MAX_OUT,
            "capped at {MAX_OUT}, got {}",
            out.len()
        );
        assert!(out.starts_with('x'), "the cut lands on a line start");
    }

    #[test]
    fn limits_take_blank_or_a_number() {
        assert_eq!(limit::<u64>(" ", "Max ops"), Ok(None));
        assert_eq!(limit::<u64>("500", "Max ops"), Ok(Some(500)));
        assert!(limit::<u32>("-1", "Timeout").is_err());
    }

    #[test]
    fn job_start_args_rejects_negative_and_omits_zero_limits() {
        assert!(job_start_args("1;", "", "-5", "").is_err());
        assert!(job_start_args("1;", "", "", "-1").is_err());
        let zero = job_start_args("1;", " demo ", "0", "0").expect("zero omits limits");
        assert_eq!(zero["label"], "demo");
        assert!(zero.get("timeout").is_none());
        assert!(zero.get("max_ops").is_none());
        let blank = job_start_args("1;", "  ", "", "").expect("blank omits limits");
        assert!(blank.get("label").is_none());
        assert!(blank.get("timeout").is_none());
        assert!(blank.get("max_ops").is_none());
        let set = job_start_args("1;", "", "120", "50000").expect("positive limits");
        assert_eq!(set["timeout"], 120);
        assert_eq!(set["max_ops"], 50_000);
    }
}

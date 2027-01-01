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
    identity::confirm_box,
    live::Job,
    remote::Site,
    shared::{self, Debounce, ExecOut, Items, ToolEvent},
    widgets,
};

/// A destructive Scripts action waiting for inline confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ConfirmTarget {
    Snippet(String),
    Env(String),
    EnvVar { env: String, name: String },
    File(String),
}

/// Validates a snippet name using the daemon's `snippet.save` rules.
fn check_snippet_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    let len = name.chars().count();
    if (1..=100).contains(&len)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c))
    {
        Ok(name)
    } else {
        Err("Snippet name must be 1 to 100 characters of letters, digits, space, . _ -".into())
    }
}

/// Validates an environment or variable identifier using the daemon's `environment.set` rules.
fn check_env_id<'a>(what: &str, raw: &'a str) -> Result<&'a str, String> {
    let trimmed = raw.trim();
    if (1..=64).contains(&trimmed.len())
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    {
        Ok(trimmed)
    } else {
        Err(format!("{what} must be 1 to 64 letters, digits, _ . or -"))
    }
}

/// Extracts `(text, line_count, total_lines)` from a `file.get` reply.
fn file_page_text(reply: &Value) -> (String, usize, usize) {
    let lines: Vec<&str> = reply["lines"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let total = usize::try_from(reply["total"].as_u64().unwrap_or(0)).unwrap_or(0);
    (lines.join("\n"), lines.len(), total)
}

/// Appends the truncated-tail hint when only part of a hosted file is loaded.
fn file_preview_display(raw: &str, loaded: usize, total: usize) -> String {
    if total > loaded {
        format!("{raw}\n… {} more lines (click Load more)", total - loaded)
    } else {
        raw.to_owned()
    }
}

/// The sub-tabs, in order (the palette lists them as `Scripts › …`).
pub(super) const TAB_NAMES: [&str; 6] =
    ["Exec", "Jobs", "Snippets", "Environments", "Files", "Hooks"];
const TABS: [&str; 6] = TAB_NAMES;
const EXEC: usize = 0;
const JOBS: usize = 1;
const SNIPPETS: usize = 2;
const ENVIRONMENTS: usize = 3;
const FILES: usize = 4;
const HOOKS: usize = 5;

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
    /// Loaded preview text without the trailing "more lines" hint.
    file_raw: String,
    file_loaded: usize,
    file_total: usize,
    /// The editor holds a new file (Save writes `file_name`), not a preview.
    file_new: bool,
    files_list_task: Option<Task<()>>,
    file_preview_task: Option<Task<()>>,
    file_pick_task: Option<Task<()>>,
    /// File put/upload/rm; separate so large uploads never block other sub-tabs.
    file_task: Option<Task<()>>,
    // Hooks.
    hooks: Entity<HooksView>,
    confirm_delete: Option<ConfirmTarget>,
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
                    let state = this.read(cx);
                    let Some(env) = state.env.clone() else {
                        return menu;
                    };
                    let Some(name) = state.env_vars().get(key).map(|v| v.name.clone()) else {
                        return menu;
                    };
                    let view = view.clone();
                    menu.item(
                        gpui::component::menu::PopupMenuItem::new("Delete…")
                            .danger()
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |v, cx| {
                                    v.confirm_delete = Some(ConfirmTarget::EnvVar {
                                        env: env.clone(),
                                        name: name.clone(),
                                    });
                                    cx.notify();
                                });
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
            cx.subscribe_in(
                &ref_query,
                window,
                |view, _, e: &InputEvent, window, cx| match e {
                    InputEvent::Change => {
                        if view.ref_query.read(cx).value().trim().is_empty() {
                            view.ref_debounce.cancel();
                            view.ref_task = None;
                            view.ref_out.update(cx, |e, cx| e.set_value("", window, cx));
                        } else {
                            view.ref_debounce.schedule(
                                window,
                                cx,
                                300,
                                |view: &mut Self, window, cx| view.search_ref(window, cx),
                            );
                        }
                    }
                    InputEvent::PressEnter { .. } => {
                        view.ref_debounce.cancel();
                        view.search_ref(window, cx);
                    }
                    _ => (),
                },
            ),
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
            file_raw: String::new(),
            file_loaded: 0,
            file_total: 0,
            file_new: false,
            files_list_task: None,
            file_preview_task: None,
            file_pick_task: None,
            file_task: None,
            hooks: cx.new(|cx| HooksView::new(window, cx)),
            confirm_delete: None,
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
        self.file_raw.clear();
        self.file_loaded = 0;
        self.file_total = 0;
        self.file_new = false;
        self.files_list_task = None;
        self.file_preview_task = None;
        self.file_pick_task = None;
        self.file_task = None;
        self.confirm_delete = None;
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

    /// Opens the Hooks tab with its dry-run test panel filled in with exchange `id`.
    pub(super) fn suggest_exchange(
        &mut self,
        id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.hooks
            .update(cx, |h, cx| h.suggest_exchange(id, window, cx));
        self.tab = HOOKS;
        cx.notify();
    }

    /// A sub-tab clicked: its list reloads (the CLI or an agent may have changed it), and the
    /// last notice goes.
    fn show_tab(&mut self, tab: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.notice = None;
        self.confirm_delete = None;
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
            let row = selected.and_then(|k| t.delegate().index_of(k));
            grid::sync_selection(t, row, cx);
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
            let row = selected.and_then(|k| t.delegate().index_of(k));
            grid::sync_selection(t, row, cx);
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
            let row = selected.and_then(|k| t.delegate().index_of(k));
            grid::sync_selection(t, row, cx);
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

    /// Runs an environment change in the read-write session, runs `on_ok` only if it succeeded,
    /// and then reloads the environments list.
    fn env_call(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
        on_ok: impl FnOnce(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) {
        self.error = None;
        self.task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => {
                        on_ok(view, window, cx);
                        view.refresh_envs(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn env_mutate(
        &mut self,
        f: &'static str,
        args: Value,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.env_call(f, args, window, cx, |_, _, _| {});
    }

    fn add_env(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.env_new.read(cx).value().to_string();
        let env = match check_env_id("Environment name", &raw) {
            Ok(name) => name.to_owned(),
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        // An environment exists once it holds a variable: start it with an empty `base`.
        let selected = env.clone();
        self.env_call(
            "environment.set",
            json!({"env": env, "name": "base", "value": ""}),
            window,
            cx,
            move |view, window, cx| {
                fill(&view.env_new, "", window, cx);
                view.env = Some(selected);
            },
        );
    }

    fn delete_env(&mut self, env: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        let removed = env.clone();
        self.env_call(
            "environment.rm",
            json!({"env": env}),
            window,
            cx,
            move |view, _, _| {
                if view.env.as_deref() == Some(removed.as_str()) {
                    view.env = None;
                }
            },
        );
    }

    fn save_var(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(env) = self.env.clone() else {
            self.error = Some("Create or pick an environment first.".to_owned());
            cx.notify();
            return;
        };
        let raw = self.var_name.read(cx).value().to_string();
        let name = match check_env_id("Variable name", &raw) {
            Ok(name) => name.to_owned(),
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        let value = self.var_value.read(cx).value().to_string();
        self.env_mutate(
            "environment.set",
            json!({"env": env, "name": name, "value": value}),
            window,
            cx,
        );
    }

    fn unset_var(
        &mut self,
        env: String,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.confirm_delete = None;
        self.env_mutate(
            "environment.unset",
            json!({"env": env, "name": name}),
            window,
            cx,
        );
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
        self.confirm_delete = None;
        self.file_raw.clear();
        self.file_loaded = 0;
        self.file_total = 0;
        fill(&self.file_name, name.clone(), window, cx);
        let expected = name.clone();
        self.file_preview_task = Some(shared::request(
            window,
            cx,
            false,
            "file.get",
            json!({"name": name, "offset": 0, "limit": 200}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.file_preview_task = None;
                if view.file.as_deref() != Some(expected.as_str()) {
                    return;
                }
                let text = match result {
                    Ok(v) => {
                        let (raw, loaded, total) = file_page_text(&v);
                        view.file_raw = raw;
                        view.file_loaded = loaded;
                        view.file_total = total;
                        file_preview_display(&view.file_raw, loaded, total)
                    }
                    Err(e) => e,
                };
                view.file_text
                    .update(cx, |e, cx| e.set_value(text, window, cx));
            },
        ));
        cx.notify();
    }

    fn load_more_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.file.clone() else {
            return;
        };
        if self.file_preview_task.is_some() || self.file_loaded >= self.file_total {
            return;
        }
        let expected = name.clone();
        let offset = self.file_loaded;
        self.file_preview_task = Some(shared::request(
            window,
            cx,
            false,
            "file.get",
            json!({"name": name, "offset": offset, "limit": 500}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.file_preview_task = None;
                if view.file.as_deref() != Some(expected.as_str()) || view.file_loaded != offset {
                    return;
                }
                match result {
                    Ok(v) => {
                        let (page, count, total) = file_page_text(&v);
                        if !page.is_empty() {
                            if !view.file_raw.is_empty() {
                                view.file_raw.push('\n');
                            }
                            view.file_raw.push_str(&page);
                        }
                        view.file_loaded += count;
                        view.file_total = total;
                        let display =
                            file_preview_display(&view.file_raw, view.file_loaded, view.file_total);
                        view.file_text
                            .update(cx, |e, cx| e.set_value(display, window, cx));
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn new_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file = None;
        self.file_raw.clear();
        self.file_loaded = 0;
        self.file_total = 0;
        self.file_new = true;
        self.confirm_delete = None;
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
                |view: &mut Self, result, window, cx| view.file_saved(result, true, window, cx),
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
                let task = shared::upload_hosted(window, cx, path, Self::file_uploaded);
                view.file_done(task, cx);
            },
        ));
    }

    /// An upload ended; a new file typed meanwhile stays in the editor.
    fn file_uploaded(
        &mut self,
        result: Result<Value, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let typed = self.file_new && !self.file_text.read(cx).value().is_empty();
        self.file_saved(result, !typed, window, cx);
    }

    fn file_done(&mut self, task: Task<()>, cx: &mut Context<Self>) {
        self.error = None;
        self.file_task = Some(task);
        cx.notify();
    }

    /// A file was stored: lists it, and with `show` opens it in the preview.
    fn file_saved(
        &mut self,
        result: Result<Value, String>,
        show: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.file_task = None;
        match result {
            Ok(v) => {
                let path = v["path"].as_str().unwrap_or_default();
                let site = cx.global::<shared::Shared>().site.as_ref();
                self.notice = Some(match site.and_then(Site::host) {
                    Some(host) => format!("Saved {path} on {host}."),
                    None => format!("Saved {path}."),
                });
                if let Some(name) = v["name"].as_str().filter(|_| show) {
                    self.preview_file(name.to_owned(), window, cx);
                }
                self.refresh_files(window, cx);
            }
            Err(e) => self.error = Some(e),
        }
    }

    fn delete_file(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        let removed = name.clone();
        self.file_done(
            shared::request(
                window,
                cx,
                true,
                "file.rm",
                json!({"name": name}),
                move |view: &mut Self, result: Result<Value, String>, window, cx| {
                    view.file_task = None;
                    match result {
                        Ok(_) => {
                            if view.file.as_deref() == Some(removed.as_str()) {
                                view.file = None;
                                view.file_raw.clear();
                                view.file_loaded = 0;
                                view.file_total = 0;
                                view.file_preview_task = None;
                                fill(&view.file_name, "", window, cx);
                                view.file_text
                                    .update(cx, |e, cx| e.set_value("", window, cx));
                            }
                            view.notice = Some(format!("Deleted {removed}."));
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
            self.error = Some("Enter a Rhai expression or statement to run.".to_owned());
            cx.notify();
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
        let raw = self.save_name.read(cx).value().to_string();
        let name = match check_snippet_name(&raw) {
            Ok(name) => name.to_owned(),
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        let source = self.exec_source.read(cx).value().to_string();
        self.save_snippet_args(
            json!({"name": name, "source": source, "kind": "exec"}),
            None,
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
        let raw = self.snippet_name.read(cx).value().to_string();
        let name = match check_snippet_name(&raw) {
            Ok(name) => name.to_owned(),
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        let args = json!({
            "name": name,
            "kind": KINDS[self.snippet_kind],
            "note": self.snippet_note.read(cx).value().to_string(),
            "source": self.snippet_source.read(cx).value().to_string(),
        });
        self.save_snippet_args(args, Some(name), window, cx);
    }

    fn save_snippet_args(
        &mut self,
        args: Value,
        select_snippet: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
                        // Unless the form shows another snippet by now.
                        if let Some(selected) = select_snippet
                            && view.snippet_name.read(cx).value().trim() == selected
                        {
                            view.snippet = Some(selected);
                        }
                        view.notice = Some(format!("Saved snippet {name}."));
                        view.refresh_snippets(window, cx);
                    }
                    Err(e) => view.error = Some(e),
                }
            },
        ));
        cx.notify();
    }

    fn delete_snippet(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        let removed = name.clone();
        self.task = Some(shared::request(
            window,
            cx,
            true,
            "snippet.rm",
            json!({"name": name}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.task = None;
                match result {
                    Ok(_) => {
                        if view.snippet.as_deref() == Some(removed.as_str()) {
                            view.show_snippet(None, window, cx);
                        }
                        view.notice = Some(format!("Deleted snippet {removed}."));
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

    fn snippet_to_hooks(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.snippet_name.read(cx).value().to_string();
        let source = self.snippet_source.read(cx).value().to_string();
        let note = self.snippet_note.read(cx).value().to_string();
        self.hooks
            .update(cx, |h, cx| h.load_source(name, source, note, window, cx));
        self.tab = HOOKS;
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
                    .flex_wrap()
                    .py_1()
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
            .child(
                widgets::button("job-empty-focus", "Edit script", cx)
                    .primary()
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.job_source.update(cx, |e, cx| e.focus(window, cx));
                    })),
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
        let confirm = match &self.confirm_delete {
            Some(ConfirmTarget::Snippet(name)) => {
                let rm = name.clone();
                Some(
                    div().px_3().py_2().child(confirm_box(
                        format!("Delete snippet \u{201c}{name}\u{201d}?"),
                        "This removes the saved Rhai snippet from the project.",
                        widgets::button("snippet-rm-cancel", "Cancel", cx).on_click(cx.listener(
                            |view, _, _, cx| {
                                view.confirm_delete = None;
                                cx.notify();
                            },
                        )),
                        widgets::button("snippet-rm-confirm", "Delete", cx)
                            .danger()
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.delete_snippet(rm.clone(), window, cx)
                            })),
                        cx,
                    )),
                )
            }
            _ => None,
        };
        let table = if self.snippets.is_empty() {
            widgets::empty(
                "No snippets yet",
                "Save Rhai here, from Exec, or with kage snippet save NAME @file.rhai.",
                cx,
            )
            .child(
                widgets::button("snippet-empty-new", "New snippet", cx)
                    .primary()
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.show_snippet(None, window, cx);
                        view.snippet_name.update(cx, |i, cx| i.focus(window, cx));
                    })),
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
        let is_hook = self.snippet_kind == 3;
        let form = v_flex()
            .size_full()
            .border_l_1()
            .border_color(t.border)
            .children(confirm)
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
                        widgets::button("snippet-delete", "Delete…", cx)
                            .ghost()
                            .disabled(busy || self.snippet.is_none())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.confirm_delete =
                                    view.snippet.clone().map(ConfirmTarget::Snippet);
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .when(is_hook, |el| {
                        el.child(
                            widgets::button("snippet-hooks", "Open in Hooks", cx)
                                .ghost()
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.snippet_to_hooks(window, cx)
                                })),
                        )
                    })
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
                    .accessibility_label(SharedString::from(format!(
                        "Use {env} as active environment"
                    )))
                    .on_click(cx.listener(
                        move |view, on: &bool, window, cx| {
                            let target = if *on { use_env.clone() } else { String::new() };
                            view.env_mutate("environment.use", json!({"env": target}), window, cx);
                        },
                    )),
                )
                .child(div().flex_1().min_w_0().truncate().child(env.clone()))
                .when(active == env, |el| {
                    el.child(widgets::badge("Active", t.success))
                })
                .child(widgets::label(item.vars.len().to_string(), cx))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.env = Some(env.clone());
                    view.confirm_delete = None;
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
                        el.child(
                            widgets::empty(
                                "No environments yet",
                                "Add an environment below to store {{env:NAME}} variables.",
                                cx,
                            )
                            .child(
                                widgets::button("env-empty-focus", "New environment", cx)
                                    .primary()
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.env_new.update(cx, |i, cx| i.focus(window, cx));
                                    })),
                            ),
                        )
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
        let selected_var = {
            let typed = self.var_name.read(cx).value().trim().to_owned();
            (!typed.is_empty() && self.env_vars().iter().any(|v| v.name == typed)).then_some(typed)
        };
        let confirm = match &self.confirm_delete {
            Some(ConfirmTarget::Env(target)) => {
                let rm = target.clone();
                Some(
                    div().px_3().py_2().child(confirm_box(
                        format!("Delete environment \u{201c}{target}\u{201d}?"),
                        "All variables in this environment are deleted.",
                        widgets::button("env-rm-cancel", "Cancel", cx).on_click(cx.listener(
                            |view, _, _, cx| {
                                view.confirm_delete = None;
                                cx.notify();
                            },
                        )),
                        widgets::button("env-rm-confirm", "Delete", cx)
                            .danger()
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.delete_env(rm.clone(), window, cx)
                            })),
                        cx,
                    )),
                )
            }
            Some(ConfirmTarget::EnvVar {
                env: target_env,
                name,
            }) => {
                let rm_env = target_env.clone();
                let rm_name = name.clone();
                Some(
                    div().px_3().py_2().child(confirm_box(
                        format!("Delete variable \u{201c}{name}\u{201d} from {target_env}?"),
                        "Requests using {{env:NAME}} will no longer resolve this variable.",
                        widgets::button("var-rm-cancel", "Cancel", cx).on_click(cx.listener(
                            |view, _, _, cx| {
                                view.confirm_delete = None;
                                cx.notify();
                            },
                        )),
                        widgets::button("var-rm-confirm", "Delete", cx)
                            .danger()
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.unset_var(rm_env.clone(), rm_name.clone(), window, cx)
                            })),
                        cx,
                    )),
                )
            }
            _ => None,
        };
        let var_body = if self.env_vars().is_empty() {
            widgets::empty(
                if env.is_some() {
                    "No variables yet"
                } else {
                    "No environment selected"
                },
                if env.is_some() {
                    "Enter a name and value below, then click Save."
                } else {
                    "Create or pick an environment on the left."
                },
                cx,
            )
            .into_any_element()
        } else {
            grid::table(&self.var_table, cx)
                .accessibility_label("Environment variables")
                .into_any_element()
        };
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
                        widgets::button("env-delete", "Delete environment…", cx)
                            .ghost()
                            .disabled(busy || env.is_none())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.confirm_delete = view.env.clone().map(ConfirmTarget::Env);
                                cx.notify();
                            })),
                    ),
            )
            .children(confirm)
            .child(div().flex_1().min_h_0().child(var_body))
            .child(
                widgets::toolbar(cx)
                    .border_t_1()
                    .border_color(t.border)
                    .child(div().w(px(180.)).child(widgets::input(&self.var_name, "Name", cx)))
                    .child(div().flex_1().child(widgets::input(&self.var_value, "Value", cx)))
                    .when_some(selected_var, |el, name| {
                        let target_env = env.clone();
                        el.child(
                            widgets::button("var-delete", "Delete…", cx)
                                .ghost()
                                .disabled(busy || target_env.is_none())
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    if let Some(target_env) = target_env.clone() {
                                        view.confirm_delete = Some(ConfirmTarget::EnvVar {
                                            env: target_env,
                                            name: name.clone(),
                                        });
                                        cx.notify();
                                    }
                                })),
                        )
                    })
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
        let busy = self.file_task.is_some();
        let has_more = !self.file_new && self.file.is_some() && self.file_loaded < self.file_total;
        let path = self
            .file
            .as_ref()
            .and_then(|n| self.files.iter().find(|f| &f.name == n))
            .map(|f| f.path.clone());
        let confirm = match &self.confirm_delete {
            Some(ConfirmTarget::File(name)) => {
                let rm = name.clone();
                Some(
                    div().px_3().py_2().child(confirm_box(
                        format!("Delete hosted file \u{201c}{name}\u{201d}?"),
                        "Wordlists and scan checks referencing this file will stop finding it.",
                        widgets::button("file-rm-cancel", "Cancel", cx).on_click(cx.listener(
                            |view, _, _, cx| {
                                view.confirm_delete = None;
                                cx.notify();
                            },
                        )),
                        widgets::button("file-rm-confirm", "Delete", cx)
                            .danger()
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.delete_file(rm.clone(), window, cx)
                            })),
                        cx,
                    )),
                )
            }
            _ => None,
        };
        let table = if self.files.is_empty() {
            widgets::empty(
                "No hosted files yet",
                "Upload wordlists here or with kage file put NAME --content @local.txt; Intruder's Runtime file payloads read them.",
                cx,
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("file-empty-upload", "Upload…", cx)
                            .primary()
                            .disabled(busy)
                            .on_click(
                                cx.listener(|view, _, window, cx| view.upload_file(window, cx)),
                            ),
                    )
                    .child(
                        widgets::button("file-empty-new", "New file", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| view.new_file(window, cx))),
                    ),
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
                    .when(has_more, |el| {
                        el.child(
                            widgets::button("file-more", "Load more", cx)
                                .ghost()
                                .disabled(self.file_preview_task.is_some())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.load_more_file(window, cx)
                                })),
                        )
                    })
                    .child(div().flex_1())
                    .child(
                        widgets::button("file-copy", "Copy path", cx)
                            .ghost()
                            .disabled(path.is_none())
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if let Some(p) = path.clone() {
                                    cx.write_to_clipboard(ClipboardItem::new_string(p));
                                    view.notice = Some("Copied hosted file path.".to_owned());
                                    cx.notify();
                                }
                            })),
                    )
                    .child(
                        widgets::button("file-delete", "Delete…", cx)
                            .ghost()
                            .disabled(busy || self.file.is_none())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.confirm_delete = view.file.clone().map(ConfirmTarget::File);
                                cx.notify();
                            })),
                    ),
            )
            .children(confirm)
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

    #[gpui_kit::test]
    async fn job_updates_and_uploads_leave_the_files_tab_alone(cx: &mut gpui_kit::TestAppContext) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        cx.update(|cx| shared::init_test(runtime.handle().clone(), None, cx));
        let (window, view) = cx
            .update(|cx| {
                gpui_kit::open_window(WindowOptions::default(), cx, |window, cx| {
                    cx.new(|cx| ScriptsView::new(window, cx))
                })
            })
            .await
            .unwrap();
        cx.update_window(window, |_, _, cx| {
            view.update(cx, |v, cx| {
                v.files = vec![HostedFile {
                    name: "users.txt".into(),
                    ..HostedFile::default()
                }];
                v.file = Some("users.txt".into());
                v.update_tables(cx);
            });
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, window, cx| {
            view.update(cx, |v, cx| {
                // "Load more" was used and a delete question is open when a job reports progress.
                v.file_loaded = 700;
                v.confirm_delete = Some(ConfirmTarget::File("users.txt".into()));
                v.jobs(&[], window, cx);
            });
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(window, |_, window, cx| {
            view.update(cx, |v, cx| {
                assert_eq!(v.file_loaded, 700);
                assert!(v.confirm_delete.is_some());

                // An upload ends while a new file is being typed.
                v.new_file(window, cx);
                v.file_text
                    .update(cx, |e, cx| e.set_value("typed", window, cx));
                let reply = json!({"name": "big.txt", "path": "/p/big.txt"});
                v.file_uploaded(Ok(reply), window, cx);
                assert!(v.file_new);
                assert_eq!(v.file_text.read(cx).value(), "typed");
            });
        })
        .unwrap();
    }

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

    #[test]
    fn snippet_and_env_validators_match_daemon_rules() {
        assert_eq!(
            check_snippet_name(" my probe_1.rhai "),
            Ok("my probe_1.rhai")
        );
        assert!(check_snippet_name("").is_err());
        assert!(check_snippet_name("dir/probe").is_err());
        assert!(check_snippet_name(&"a".repeat(101)).is_err());

        assert_eq!(
            check_env_id("Environment name", " staging-1.a_b "),
            Ok("staging-1.a_b")
        );
        assert!(check_env_id("Environment name", "").is_err());
        assert!(check_env_id("Environment name", "bad name").is_err());
        assert!(check_env_id("Variable name", "a/b").is_err());
        assert!(check_env_id("Variable name", &"x".repeat(65)).is_err());
    }

    #[test]
    fn file_preview_formats_paging_hint() {
        let reply = json!({"lines": ["alpha", "beta"], "total": 5});
        let (raw, loaded, total) = file_page_text(&reply);
        assert_eq!((raw.as_str(), loaded, total), ("alpha\nbeta", 2, 5));
        assert_eq!(
            file_preview_display(&raw, loaded, total),
            "alpha\nbeta\n… 3 more lines (click Load more)"
        );
        assert_eq!(file_preview_display(&raw, 5, 5), "alpha\nbeta");
    }
}

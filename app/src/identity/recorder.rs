//! Login recorder: records a login in a browser profile and saves it as a persona's login.

use gpui::{
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::{EditorState, InputState},
        table::TableState,
        v_flex,
    },
    prelude::*,
    *,
};
use serde_json::{Value, json};

use super::super::{
    browser::remote_host,
    field, fill,
    grid::{self, Grid, GridRow},
    preferences::Tool,
    shared::{self, Debounce, ToolEvent},
    widgets,
};
use super::{editor_box, group, names, valid_key};

/// How often a recording's steps are read.
const POLL_MS: u64 = 1000;

/// Whether a `browser.record_start` error asks to restart a headless profile with a window.
fn needs_headed_restart(err: &str) -> bool {
    err.contains("--restart") || err.contains("already running headless")
}

/// Builds the `browser.start` arguments that restart a running headless profile headed.
fn restart_headed_args(name: &str) -> Value {
    json!({"name": name, "headed": true, "restart": true})
}

/// Builds `browser.record_start` arguments, omitting `account` when none is selected.
fn record_start_args(name: &str, url: &str, headed: bool, account: Option<&str>) -> Value {
    let mut args = json!({"name": name, "url": url, "headed": headed});
    if let Some(account) = account {
        args["account"] = json!(account);
    }
    args
}

/// The #, Action, Target and Value cells of recorded step `i`.
fn step_cells(i: usize, step: &Value) -> [String; 4] {
    let target = ["selector", "url", "contains", "key"]
        .iter()
        .filter_map(|k| step[*k].as_str())
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    let value = ["value", "checked", "ms", "timeout_ms"]
        .iter()
        .map(|k| &step[*k])
        .find(|v| !v.is_null())
        .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
        .unwrap_or_default();
    [
        (i + 1).to_string(),
        step["action"].as_str().unwrap_or_default().to_owned(),
        target.to_owned(),
        value,
    ]
}

/// Moves step `i` of `steps` by `by` (−1 up, +1 down) or removes it (`by` 0); false when
/// there is nothing to do.
fn edit_steps(steps: &mut Vec<Value>, i: usize, by: isize) -> bool {
    if i >= steps.len() {
        return false;
    }
    if by == 0 {
        steps.remove(i);
        return true;
    }
    let Some(j) = i.checked_add_signed(by).filter(|j| *j < steps.len()) else {
        return false;
    };
    steps.swap(i, j);
    true
}

/// Writes the edited target and value into `step`, in the keys `step_cells` read them from
/// (numbers and booleans stay numbers and booleans; invalid values are rejected before mutating).
fn set_step_fields(step: &mut Value, target: &str, value: &str) -> Result<(), String> {
    let value_key = ["value", "checked", "ms", "timeout_ms"]
        .into_iter()
        .find(|k| !step[*k].is_null());
    let parsed = match value_key {
        Some(k) => match &step[k] {
            Value::Number(_) => {
                let n = value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("{k}: enter a non-negative whole number."))?;
                Some((k, json!(n)))
            }
            Value::Bool(_) => {
                let b = match value.trim() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(format!("{k}: enter true or false.")),
                };
                Some((k, json!(b)))
            }
            _ => Some((k, json!(value))),
        },
        None => None,
    };
    if let Some(k) = ["selector", "url", "contains", "key"]
        .into_iter()
        .find(|k| step[*k].is_string())
    {
        step[k] = json!(target);
    }
    if let Some((k, v)) = parsed {
        step[k] = v;
    }
    Ok(())
}

pub(in crate::desktop) struct RecorderPanel {
    profiles: Vec<String>,
    accounts: Vec<String>,
    profile_ix: usize,
    /// 0 = no account, else the index into `accounts` plus one.
    account_ix: usize,
    url: Entity<InputState>,
    persona: Entity<InputState>,
    success_url: Entity<InputState>,
    success_selector: Entity<InputState>,
    headed: bool,
    /// The profile recording a login.
    recording: Option<String>,
    steps: Vec<Value>,
    table: Entity<TableState<Grid>>,
    /// The last recording, when it was stopped without a persona.
    result: Entity<EditorState>,
    unsaved: bool,
    /// That recording's login (`browser.record_stop` login), saved with the edited steps.
    login: Option<Value>,
    /// The step being edited: its index, target and value inputs.
    step_edit: Option<(usize, Entity<InputState>, Entity<InputState>)>,
    /// Set when `browser.record_start` refused because this profile already runs headless.
    restart_profile: Option<String>,
    list_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
    show_task: Option<Task<()>>,
    error: Option<String>,
    list_error: Option<String>,
    poll: Debounce,
    debounce: Debounce,
}

impl EventEmitter<ToolEvent> for RecorderPanel {}

impl RecorderPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self {
            profiles: Vec::new(),
            accounts: Vec::new(),
            profile_ix: 0,
            account_ix: 0,
            url: field("https://example.com/login", window, cx),
            persona: field("Persona name (optional)", window, cx),
            success_url: field("Default: the final page's path", window, cx),
            success_selector: field("Optional", window, cx),
            headed: true,
            recording: None,
            steps: Vec::new(),
            table: grid::state(
                Grid::new(&[
                    ("#", 50.),
                    ("Action", 110.),
                    ("Target", 320.),
                    ("Value", 260.),
                ]),
                window,
                cx,
            ),
            result: cx.new(|cx| EditorState::new(window, cx).line_number(true)),
            unsaved: false,
            login: None,
            step_edit: None,
            restart_profile: None,
            list_task: None,
            action_task: None,
            show_task: None,
            error: None,
            list_error: None,
            poll: Debounce::default(),
            debounce: Debounce::default(),
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load_lists(window, cx);
    }

    /// Browser profiles or accounts may have changed, or a recording ended.
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.load_lists(window, cx)
            });
    }

    /// Forgets the project's state. A recording keeps running in the daemon: its session may
    /// not be this one.
    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.profiles.clear();
        self.accounts.clear();
        self.profile_ix = 0;
        self.account_ix = 0;
        self.recording = None;
        self.steps.clear();
        self.unsaved = false;
        self.login = None;
        self.step_edit = None;
        self.restart_profile = None;
        self.list_task = None;
        self.action_task = None;
        self.show_task = None;
        self.error = None;
        self.list_error = None;
        self.poll.cancel();
        self.debounce.cancel();
        for f in [
            &self.url,
            &self.persona,
            &self.success_url,
            &self.success_selector,
        ] {
            fill(f, "", window, cx);
        }
        self.result.update(cx, |s, cx| s.set_value("", window, cx));
        self.rebuild_table(cx);
    }

    fn load_lists(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                Ok((
                    names(&mut api, "browser.ls", "name").await?,
                    names(&mut api, "account.ls", "name").await?,
                ))
            },
            |view: &mut Self, result: Result<(Vec<String>, Vec<String>), String>, window, cx| {
                view.list_task = None;
                match result {
                    Ok((profiles, accounts)) => {
                        view.list_error = None;
                        // Keep the picked profile and account when they still exist.
                        let profile = view.profiles.get(view.profile_ix).cloned();
                        let account = view
                            .account_ix
                            .checked_sub(1)
                            .and_then(|i| view.accounts.get(i))
                            .cloned();
                        view.profile_ix = profile
                            .and_then(|p| profiles.iter().position(|x| *x == p))
                            .unwrap_or(0);
                        view.account_ix = account
                            .and_then(|a| accounts.iter().position(|x| *x == a))
                            .map_or(0, |i| i + 1);
                        view.profiles = profiles;
                        view.accounts = accounts;
                        view.probe(window, cx);
                    }
                    Err(e) => view.list_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    /// Adopts a recording the daemon already runs in the selected profile (started from
    /// another window or the CLI), so it can be stopped or discarded here.
    fn probe(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.recording.is_some() {
            return;
        }
        let Some(name) = self.profiles.get(self.profile_ix).cloned() else {
            return;
        };
        self.show_task = Some(shared::request(
            window,
            cx,
            false,
            "browser.record_show",
            json!({"name": name}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.show_task = None;
                // "Not recording" is the usual answer: nothing to adopt.
                let Ok(v) = result else { return };
                if view.recording.is_some() || view.profiles.get(view.profile_ix) != Some(&name) {
                    return;
                }
                view.recording = Some(name);
                view.steps = v["steps"].as_array().cloned().unwrap_or_default();
                view.unsaved = false;
                view.rebuild_table(cx);
                view.poll.schedule(window, cx, POLL_MS, Self::show);
            },
        ));
    }

    fn rebuild_table(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| GridRow::new(i, step_cells(i, s)))
            .collect();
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
        if self.action_task.is_some() || self.recording.is_some() {
            return;
        }
        let Some(name) = self.profiles.get(self.profile_ix).cloned() else {
            return self.fail("Create a browser profile in Browser first.", cx);
        };
        let url = self.url.read(cx).value().trim().to_owned();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return self.fail("Enter the login page as an http(s) URL.", cx);
        }
        let account = self
            .account_ix
            .checked_sub(1)
            .and_then(|i| self.accounts.get(i))
            .map(String::as_str);
        let headed = self.headed;
        let args = record_start_args(&name, &url, headed, account);
        self.restart_profile = None;
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "browser.record_start",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(_) => {
                        view.restart_profile = None;
                        view.recording = Some(name.clone());
                        view.steps.clear();
                        view.unsaved = false;
                        view.rebuild_table(cx);
                        cx.emit(ToolEvent::Info(format!("Recording login in {name}")));
                        view.poll.schedule(window, cx, POLL_MS, Self::show);
                    }
                    Err(e) if e.contains("already recording") => {
                        view.restart_profile = None;
                        view.recording = Some(name.clone());
                        view.steps.clear();
                        view.unsaved = false;
                        view.rebuild_table(cx);
                        cx.emit(ToolEvent::Info(format!(
                            "{name} is already recording a login: showing it"
                        )));
                        view.show(window, cx);
                    }
                    Err(e) => {
                        if headed && needs_headed_restart(&e) {
                            view.restart_profile = Some(name.clone());
                        }
                        view.error = Some(e.clone());
                        cx.emit(ToolEvent::Error(e));
                    }
                }
            },
        ));
        cx.notify();
    }

    /// Restarts the headless profile with a window and immediately starts recording.
    fn restart_headed_and_record(
        &mut self,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.action_task.is_some() || self.recording.is_some() {
            return;
        }
        let url = self.url.read(cx).value().trim().to_owned();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return self.fail("Enter the login page as an http(s) URL.", cx);
        }
        let account = self
            .account_ix
            .checked_sub(1)
            .and_then(|i| self.accounts.get(i))
            .cloned();
        let rec_args = record_start_args(&name, &url, true, account.as_deref());
        let start_args = restart_headed_args(&name);
        self.error = None;
        self.action_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                super::super::live::call::<Value>(&mut api, false, "browser.start", start_args)
                    .await?;
                super::super::live::call::<Value>(&mut api, false, "browser.record_start", rec_args)
                    .await
            },
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(_) => {
                        view.restart_profile = None;
                        view.recording = Some(name.clone());
                        view.steps.clear();
                        view.unsaved = false;
                        view.rebuild_table(cx);
                        cx.emit(ToolEvent::Info(format!(
                            "Restarted {name} headed and started recording"
                        )));
                        view.poll.schedule(window, cx, POLL_MS, Self::show);
                    }
                    Err(e) if e.contains("already recording") => {
                        view.restart_profile = None;
                        view.recording = Some(name.clone());
                        view.steps.clear();
                        view.unsaved = false;
                        view.rebuild_table(cx);
                        cx.emit(ToolEvent::Info(format!(
                            "{name} is already recording a login: showing it"
                        )));
                        view.show(window, cx);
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

    /// Reads the recording's steps, then polls again while it runs.
    fn show(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.recording.clone() else {
            return;
        };
        self.show_task = Some(shared::request(
            window,
            cx,
            false,
            "browser.record_show",
            json!({"name": name}),
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.show_task = None;
                if view.recording.as_ref() != Some(&name) {
                    return;
                }
                match result {
                    Ok(v) => {
                        view.steps = v["steps"].as_array().cloned().unwrap_or_default();
                        view.rebuild_table(cx);
                    }
                    Err(e) if e.contains("not recording") => {
                        view.end_recording();
                        view.error = Some("The recording ended outside this window.".to_owned());
                        return;
                    }
                    Err(e) => view.error = Some(e),
                }
                view.poll.schedule(window, cx, POLL_MS, Self::show);
            },
        ));
    }

    fn end_recording(&mut self) {
        self.recording = None;
        self.pause_poll();
    }

    fn pause_poll(&mut self) {
        self.poll.cancel();
        self.show_task = None;
    }

    /// "Stop and save": the recording becomes a persona's login, or is shown as JSON.
    fn stop(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.recording.clone() else {
            return;
        };
        if self.action_task.is_some() {
            return;
        }
        let persona = self.persona.read(cx).value().trim().to_owned();
        if !persona.is_empty() && !valid_key(&persona) {
            return self.fail("Persona names use letters, digits, - _ . (≤ 64).", cx);
        }
        let mut args = json!({"name": name});
        for (k, f) in [
            ("success_url", &self.success_url),
            ("success_selector", &self.success_selector),
        ] {
            let v = f.read(cx).value().trim().to_owned();
            if !v.is_empty() {
                args[k] = json!(v);
            }
        }
        if !persona.is_empty() {
            args["persona"] = json!(persona);
        }
        self.error = None;
        // The daemon drops the recording before its browser closes: a poll in between would
        // report it ended elsewhere.
        self.pause_poll();
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "browser.record_stop",
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(reply) => {
                        view.end_recording();
                        // The last poll may predate the final steps.
                        view.steps = reply["login"]["steps"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default();
                        view.rebuild_table(cx);
                        let n = view.steps.len();
                        if persona.is_empty() {
                            let json = format!("{:#}", reply["login"]);
                            view.result
                                .update(cx, |s, cx| s.set_value(json, window, cx));
                            view.unsaved = true;
                            view.login = Some(reply["login"].clone());
                            cx.emit(ToolEvent::Info(format!(
                                "Recorded {n} login steps in {name}"
                            )));
                        } else {
                            cx.emit(ToolEvent::Info(format!(
                                "Saved {n} recorded steps as the login of persona {persona}"
                            )));
                        }
                    }
                    Err(e) => {
                        view.error = Some(e.clone());
                        cx.emit(ToolEvent::Error(e));
                        view.poll.schedule(window, cx, POLL_MS, Self::show);
                    }
                }
            },
        ));
        cx.notify();
    }

    /// Ends the recording without keeping it.
    fn discard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(name) = self.recording.clone() else {
            return;
        };
        if self.action_task.is_some() {
            return;
        }
        self.error = None;
        self.pause_poll();
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "browser.record_stop",
            json!({"name": name}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(_) => {
                        view.end_recording();
                        view.steps.clear();
                        view.step_edit = None;
                        view.login = None;
                        view.unsaved = false;
                        view.result.update(cx, |s, cx| s.set_value("", window, cx));
                        view.rebuild_table(cx);
                    }
                    // The daemon keeps a recording it cannot end (e.g. one that fails validation).
                    Err(e) => {
                        view.error = Some(e.clone());
                        cx.emit(ToolEvent::Error(e));
                        view.poll.schedule(window, cx, POLL_MS, Self::show);
                    }
                }
            },
        ));
        cx.notify();
    }

    /// Keeps `login["steps"]` and the JSON preview editor in sync with `self.steps`.
    fn sync_result(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(login) = self.login.as_mut() else {
            return;
        };
        login["steps"] = json!(self.steps);
        let json = format!("{login:#}");
        self.result
            .update(cx, |s, cx| s.set_value(json, window, cx));
    }

    /// Moves step `i` by `by` (−1 up, +1 down), or removes it (`by` 0).
    fn move_step(&mut self, i: usize, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        self.step_edit = None;
        if !edit_steps(&mut self.steps, i, by) {
            return;
        }
        self.sync_result(window, cx);
        self.rebuild_table(cx);
        cx.notify();
    }

    fn start_step_edit(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(step) = self.steps.get(i) else {
            return;
        };
        let [_, _, target, value] = step_cells(i, step);
        let t = field("Target", window, cx);
        let v = field("Value", window, cx);
        fill(&t, target, window, cx);
        fill(&v, value, window, cx);
        self.step_edit = Some((i, t, v));
        cx.notify();
    }

    fn save_step_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((i, t, v)) = &self.step_edit else {
            return;
        };
        let i = *i;
        let (target, value) = (
            t.read(cx).value().to_string(),
            v.read(cx).value().to_string(),
        );
        if let Some(step) = self.steps.get_mut(i)
            && let Err(e) = set_step_fields(step, &target, &value)
        {
            return self.fail(e, cx);
        }
        self.error = None;
        self.step_edit = None;
        self.sync_result(window, cx);
        self.rebuild_table(cx);
        cx.notify();
    }

    /// Save to persona: the recorded login with the edited steps; the persona's headers, jar
    /// and indicators stay (read with `persona.show reveal`).
    fn save_to_persona(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let key = self.persona.read(cx).value().trim().to_owned();
        if !valid_key(&key) {
            return self.fail("Enter the persona to save to (letters, digits, - _ .).", cx);
        }
        let Some(mut login) = self.login.clone() else {
            return;
        };
        login["steps"] = json!(self.steps);
        for (k, f) in [
            ("success_url", &self.success_url),
            ("success_selector", &self.success_selector),
        ] {
            let v = f.read(cx).value().trim().to_owned();
            if !v.is_empty() {
                login[k] = json!(v);
            }
        }
        let persona = key.clone();
        self.error = None;
        self.action_task = Some(shared::spawn(
            window,
            cx,
            move |mut api| async move {
                let mut args = json!({"key": key, "browser_login": login});
                // `persona.show reveal` mutates (it reveals secrets), so it needs a read-write
                // session; a failure must stop the save, or persona.set would drop the data.
                // A listed persona whose file is gone (`missing`) has nothing to keep.
                let listed: shared::Items<Value> =
                    super::super::live::call(&mut api, true, "persona.ls", json!({})).await?;
                if listed
                    .items
                    .iter()
                    .any(|p| p["key"] == key.as_str() && p["missing"] != true)
                {
                    let current: Value = super::super::live::call(
                        &mut api,
                        false,
                        "persona.show",
                        json!({"key": key, "reveal": true}),
                    )
                    .await?;
                    args["headers"] = current["headers"].clone();
                    args["cookies"] = current["jar"].clone();
                    args["refresh_on"] = current["refresh_on"].clone();
                    for k in ["logged_in", "logged_out"] {
                        if !current["macro"][k].is_null() {
                            args[k] = current["macro"][k].clone();
                        }
                    }
                }
                super::super::live::call::<Value>(&mut api, false, "persona.set", args).await
            },
            move |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.action_task = None;
                match result {
                    Ok(_) => {
                        view.unsaved = false;
                        view.login = None;
                        cx.emit(ToolEvent::Info(format!(
                            "Saved {} steps as the login of persona {persona}",
                            view.steps.len()
                        )));
                    }
                    Err(e) => view.fail(e, cx),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn copy_result(&mut self, cx: &mut Context<Self>) {
        let json = self.result.read(cx).value().to_string();
        cx.write_to_clipboard(ClipboardItem::new_string(json));
        cx.emit(ToolEvent::Info("Copied the recorded login".to_owned()));
    }

    // MARK: Rendering

    fn start_form(&self, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let recording = self.recording.is_some();
        let profiles: Vec<SharedString> = self.profiles.iter().map(|p| p.clone().into()).collect();
        let mut accounts: Vec<SharedString> = vec!["None".into()];
        accounts.extend(self.accounts.iter().map(|a| SharedString::from(a.clone())));
        let note = match (&self.recording, remote_host(cx)) {
            (Some(name), None) => Some(format!(
                "Recording in {name}: log in in the browser window, then stop below."
            )),
            (Some(name), Some(host)) => Some(format!(
                "Recording in {name}: log in in the browser on {host}, then stop below."
            )),
            (None, Some(host)) if self.headed => Some(format!(
                "The browser opens on {host}: someone must log in there."
            )),
            (None, Some(host)) => Some(format!(
                "The browser runs on {host} without a window: only a script or an agent can log in."
            )),
            (None, None) => None,
        };
        v_flex()
            .flex_none()
            .gap_3()
            .p_3()
            .child(
                h_flex()
                    .flex_wrap()
                    .items_end()
                    .gap_4()
                    .child(group(
                        "Profile",
                        h_flex().child(widgets::choice_list_opts(
                            "record-profile",
                            profiles,
                            self.profile_ix,
                            recording,
                            None,
                            cx,
                            |view: &mut Self, i, window, cx| {
                                view.profile_ix = i;
                                view.restart_profile = None;
                                view.probe(window, cx);
                                cx.notify();
                            },
                        )),
                        cx,
                    ))
                    .child(group(
                        "Login URL",
                        div()
                            .w(px(360.))
                            .child(widgets::input(&self.url, "Login URL", cx).disabled(recording)),
                        cx,
                    ))
                    .child(group(
                        "Account",
                        h_flex().child(widgets::choice_list_opts(
                            "record-account",
                            accounts,
                            self.account_ix,
                            recording,
                            None,
                            cx,
                            |view: &mut Self, i, _, cx| {
                                view.account_ix = i;
                                cx.notify();
                            },
                        )),
                        cx,
                    )),
            )
            .child(
                h_flex()
                    .gap_4()
                    .child(
                        Checkbox::new("record-headed")
                            .label("Show a window")
                            .checked(self.headed)
                            .disabled(recording)
                            .on_click(cx.listener(|view, checked: &bool, _, cx| {
                                view.headed = *checked;
                                cx.notify();
                            })),
                    )
                    .child(
                        widgets::button("record-start", "Start recording", cx)
                            .primary()
                            .icon(IconName::Play)
                            .loading(busy && !recording)
                            .disabled(busy || recording)
                            .on_click(cx.listener(|view, _, window, cx| view.start(window, cx))),
                    )
                    .children(note.map(|note| widgets::label(note, cx))),
            )
    }

    fn stop_form(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.action_task.is_some();
        let input = |state: &Entity<InputState>, name: &'static str| {
            div().w(px(260.)).child(widgets::input(state, name, cx))
        };
        v_flex()
            .flex_none()
            .gap_3()
            .p_3()
            .border_t_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .flex_wrap()
                    .items_end()
                    .gap_4()
                    .child(group(
                        "Save to persona",
                        input(&self.persona, "Save to persona"),
                        cx,
                    ))
                    .child(group(
                        "Success URL",
                        input(&self.success_url, "Success URL contains"),
                        cx,
                    ))
                    .child(group(
                        "Success selector",
                        input(&self.success_selector, "Success selector"),
                        cx,
                    )),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button("record-stop", "Stop and save", cx)
                            .primary()
                            .icon(IconName::Check)
                            .loading(busy)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.stop(window, cx))),
                    )
                    .child(
                        widgets::button("record-discard", "Discard", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, window, cx| view.discard(window, cx))),
                    ),
            )
    }

    fn result_view(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        v_flex()
            .flex_none()
            .gap_2()
            .p_3()
            .border_t_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .gap_3()
                    .child(widgets::heading("Recorded login (not saved)", cx))
                    .child(
                        widgets::button("record-copy", "Copy JSON", cx)
                            .icon(IconName::Copy)
                            .on_click(cx.listener(|view, _, _, cx| view.copy_result(cx))),
                    ),
            )
            .child(
                v_flex()
                    .gap_1()
                    .children(self.steps.iter().enumerate().map(|(i, step)| {
                        let cells = step_cells(i, step);
                        let editing = self.step_edit.as_ref().filter(|(j, _, _)| *j == i);
                        let id = |what: &str| SharedString::from(format!("record-step-{what}-{i}"));
                        h_flex()
                            .gap_2()
                            .child(div().w(px(30.)).child(cells[0].clone()))
                            .child(div().w(px(80.)).child(cells[1].clone()))
                            .map(|el| match editing {
                                Some((_, t, v)) => el
                                    .child(div().flex_1().child(widgets::input(t, "Target", cx)))
                                    .child(div().w(px(160.)).child(widgets::input(v, "Value", cx)))
                                    .child(widgets::button(id("save"), "Save", cx).on_click(
                                        cx.listener(|view, _, window, cx| {
                                            view.save_step_edit(window, cx)
                                        }),
                                    )),
                                None => el
                                    .child(
                                        div().flex_1().min_w_0().truncate().child(cells[2].clone()),
                                    )
                                    .child(div().w(px(160.)).truncate().child(cells[3].clone()))
                                    .child(
                                        widgets::button(id("edit"), "Edit", cx).ghost().on_click(
                                            cx.listener(move |view, _, window, cx| {
                                                view.start_step_edit(i, window, cx)
                                            }),
                                        ),
                                    ),
                            })
                            .child(
                                widgets::button(id("up"), "↑", cx)
                                    .ghost()
                                    .tooltip("Move step up")
                                    .accessibility_label("Move step up")
                                    .disabled(i == 0)
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.move_step(i, -1, window, cx)
                                    })),
                            )
                            .child(
                                widgets::button(id("down"), "↓", cx)
                                    .ghost()
                                    .tooltip("Move step down")
                                    .accessibility_label("Move step down")
                                    .disabled(i + 1 == self.steps.len())
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.move_step(i, 1, window, cx)
                                    })),
                            )
                            .child(widgets::button(id("rm"), "Delete", cx).ghost().on_click(
                                cx.listener(move |view, _, window, cx| {
                                    view.move_step(i, 0, window, cx)
                                }),
                            ))
                    })),
            )
            .child(
                h_flex()
                    .gap_2()
                    .items_end()
                    .child(group(
                        "Persona",
                        div()
                            .w(px(200.))
                            .child(widgets::input(&self.persona, "Persona", cx)),
                        cx,
                    ))
                    .child(group(
                        "Success URL",
                        div().w(px(200.)).child(widgets::input(
                            &self.success_url,
                            "Success URL",
                            cx,
                        )),
                        cx,
                    ))
                    .child(group(
                        "Success selector",
                        div().w(px(160.)).child(widgets::input(
                            &self.success_selector,
                            "Success selector",
                            cx,
                        )),
                        cx,
                    ))
                    .child(
                        widgets::button("record-save-persona", "Save to persona", cx)
                            .primary()
                            .disabled(self.action_task.is_some() || self.login.is_none())
                            .on_click(
                                cx.listener(|view, _, window, cx| view.save_to_persona(window, cx)),
                            ),
                    ),
            )
            .child(editor_box(&self.result, "Recorded login", 120., true, cx))
    }
}

impl Render for RecorderPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let root =
            v_flex()
                .size_full()
                .min_h_0()
                .when_some(self.list_error.clone(), |el, e| {
                    el.child(widgets::banner(e, t.danger))
                })
                .when_some(self.error.clone(), |el, e| {
                    el.child(widgets::banner(e, t.danger))
                })
                .when_some(self.restart_profile.clone(), |el, name| {
                    let busy = self.action_task.is_some();
                    el.child(
                    h_flex()
                        .flex_none()
                        .px_3()
                        .pb_2()
                        .gap_2()
                        .child(
                            widgets::button(
                                "record-restart-headed",
                                "Restart headed and record",
                                cx,
                            )
                            .primary()
                            .loading(busy)
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.restart_headed_and_record(name.clone(), window, cx)
                            })),
                        )
                        .child(widgets::label(
                            "Restarts the profile with a window; session-only cookies are lost.",
                            cx,
                        )),
                )
                });
        if self.profiles.is_empty() && self.recording.is_none() {
            return root.child(
                widgets::empty(
                    "No browser profiles",
                    "Create a browser profile before recording a login.",
                    cx,
                )
                .child(
                    widgets::button("record-empty-browser", "Open Browser", cx)
                        .primary()
                        .on_click(
                            cx.listener(|_, _, _, cx| cx.emit(ToolEvent::Show(Tool::Browser))),
                        ),
                ),
            );
        }
        root.child(self.start_form(cx))
            .child(
                h_flex()
                    .flex_none()
                    .px_3()
                    .pb_1()
                    .gap_2()
                    .child(widgets::prop_label("Steps", cx))
                    .child(widgets::label(self.steps.len().to_string(), cx)),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(120.))
                    .border_t_1()
                    .border_color(t.border)
                    .child(grid::table(&self.table, cx).accessibility_label("Recorded steps")),
            )
            .map(|el| {
                if self.recording.is_some() {
                    el.child(self.stop_form(cx))
                } else if self.unsaved {
                    el.child(self.result_view(cx))
                } else {
                    el
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn steps_move_delete_and_edit() {
        let mut steps = vec![
            json!({"action": "goto", "url": "a"}),
            json!({"action": "click", "selector": "#b"}),
        ];
        assert!(
            !edit_steps(&mut steps, 0, -1),
            "the first step cannot go up"
        );
        assert!(edit_steps(&mut steps, 0, 1));
        assert_eq!(steps[0]["action"], "click");
        assert!(edit_steps(&mut steps, 1, 0));
        assert_eq!(steps.len(), 1);
        let mut wait = json!({"action": "wait_for", "selector": "#x", "timeout_ms": 5000});
        set_step_fields(&mut wait, "#y", "800").unwrap();
        assert_eq!(
            wait,
            json!({"action": "wait_for", "selector": "#y", "timeout_ms": 800})
        );
        // Invalid number is rejected without mutating target or corrupting the JSON type.
        let before = wait.clone();
        assert!(set_step_fields(&mut wait, "#z", "1s").is_err());
        assert_eq!(wait, before);
        assert!(set_step_fields(&mut wait, "#z", "-5").is_err());
        assert_eq!(wait, before);
        // A valid numeric edit afterwards still stores a JSON number.
        set_step_fields(&mut wait, "#z", "1200").unwrap();
        assert_eq!(wait["timeout_ms"], json!(1200));
        assert!(wait["timeout_ms"].is_u64());

        let mut check = json!({"action": "check", "selector": "#r", "checked": true});
        set_step_fields(&mut check, "#r", "false").unwrap();
        assert_eq!(check["checked"], false);
        // Invalid bool is rejected without mutating target or value.
        let before_check = check.clone();
        assert!(set_step_fields(&mut check, "#other", "yes").is_err());
        assert_eq!(check, before_check);
        set_step_fields(&mut check, "#other", " true ").unwrap();
        assert_eq!(check["selector"], "#other");
        assert_eq!(check["checked"], true);
    }

    #[test]
    fn step_cells_show_target_and_value() {
        assert_eq!(
            step_cells(
                0,
                &json!({"action":"fill","selector":"#u","value":"{{acct:a.user}}"})
            ),
            ["1", "fill", "#u", "{{acct:a.user}}"]
        );
        assert_eq!(
            step_cells(1, &json!({"action":"goto","url":"https://t.com/login"}))[2],
            "https://t.com/login"
        );
        assert_eq!(
            step_cells(
                2,
                &json!({"action":"wait_for","selector":"#home","timeout_ms":5000})
            )[3],
            "5000"
        );
        assert_eq!(
            step_cells(3, &json!({"action":"check","selector":"#r","checked":true}))[3],
            "true"
        );
    }

    #[test]
    fn headed_restart_detection_and_args() {
        assert!(needs_headed_restart(
            "browser profile p1 is already running headless"
        ));
        assert!(needs_headed_restart(
            "hint: kage browser start p1 --headed --restart"
        ));
        assert!(!needs_headed_restart("invalid login URL"));
        assert_eq!(
            restart_headed_args("p1"),
            json!({"name": "p1", "headed": true, "restart": true})
        );
        assert_eq!(
            record_start_args("p1", "https://e.test/login", true, None),
            json!({"name": "p1", "url": "https://e.test/login", "headed": true})
        );
        assert_eq!(
            record_start_args("p1", "https://e.test/login", true, Some("alice")),
            json!({"name": "p1", "url": "https://e.test/login", "headed": true, "account": "alice"})
        );
    }
}

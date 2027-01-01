//! Personas: the identities traffic is sent as (headers, cookie jar, login macro).

use gpui::{
    base::SelectableText,
    component::{
        ActiveTheme, Disableable, IconName,
        button::ButtonVariants,
        h_flex, h_resizable,
        input::{EditorState, InputEvent, InputState},
        resizable_panel,
        table::{TableEvent, TableState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::{
    field, fill,
    grid::{self, Grid, GridRow},
    live,
    shared::{self, Debounce, Items, ToolEvent},
    theme::{TITLE, Typeset},
    widgets,
};
use super::{confirm_box, csv, editor_box, group, names, non_empty_lines, side, valid_key};

/// A `persona.ls` / `persona.show` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Persona {
    key: String,
    generation: i64,
    missing: bool,
    headers: Vec<(String, String)>,
    cookies: Vec<Cookie>,
    /// The login exchange an HTTP refresh replays.
    refresh: Option<String>,
    refresh_steps: i64,
    browser_login: Option<BrowserLogin>,
    logged_in: Option<Value>,
    logged_out: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    path: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct BrowserLogin {
    profile: String,
    steps: i64,
    success_url: String,
}

/// What one refresh loads.
struct Lists {
    personas: Vec<Persona>,
    accounts: Vec<String>,
    profiles: Vec<String>,
}

/// The New persona / Edit form.
struct Form {
    /// 0 = learn from no traffic, else the browser profile index plus one.
    tag: usize,
    /// Edit: the persona's key (the name is fixed; `persona.set` replaces it).
    edit: Option<String>,
    /// Edit: the whole cookie jar, sent back unless Cookies is filled.
    jar: Option<Value>,
    /// Edit: a browser login macro, kept as is (the Login recorder edits it).
    browser_login: Option<Value>,
}

/// A logged-in/out indicator from its fields; all empty: none.
fn indicator(status: &str, body: &str, header: &str, url: &str) -> Result<Option<Value>, String> {
    let statuses: Vec<u16> = csv(status)
        .iter()
        .map(|s| {
            s.parse()
                .map_err(|_| format!("Indicator status {s:?}: enter numbers like 200, 302."))
        })
        .collect::<Result<_, _>>()?;
    let mut v = json!({});
    if !statuses.is_empty() {
        v["status"] = json!(statuses);
    }
    for (k, text) in [
        ("body", body.trim()),
        ("header", header.trim()),
        ("url_contains", url.trim()),
    ] {
        if !text.is_empty() {
            v[k] = json!(text);
        }
    }
    Ok(v.as_object().is_some_and(|m| !m.is_empty()).then_some(v))
}

/// Parses an optional JSON array field; blank text or `[]` yields `None`.
fn json_array_opt(text: &str, name: &str) -> Result<Option<Value>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(items)) => Ok((!items.is_empty()).then_some(Value::Array(items))),
        Ok(_) => Err(format!("{name}: enter a JSON array.")),
        Err(e) => Err(format!("{name}: {e}")),
    }
}

/// Validates and builds `persona.login` arguments, omitting empty optional overrides.
fn login_args(
    account: &str,
    from: &str,
    persona: &str,
    body: &str,
    headers: &str,
    extract: &str,
) -> Result<Value, String> {
    let from = from.trim();
    if from.is_empty() {
        return Err("Enter the exchange id of the login request.".to_owned());
    }
    let mut args = json!({"account": account, "from": from, "persona": persona});
    let body = body.trim();
    if !body.is_empty() {
        args["body"] = json!(body);
    }
    let lines = non_empty_lines(headers);
    if !lines.is_empty() {
        let mut parsed = Vec::with_capacity(lines.len());
        for raw in lines {
            let Some((name, value)) = raw.split_once(':') else {
                return Err(format!("Header must be Name: value, got {raw:?}."));
            };
            let (name, value) = (name.trim(), value.trim());
            if name.is_empty() {
                return Err(format!("Header must start with a name, got {raw:?}."));
            }
            parsed.push(format!("{name}: {value}"));
        }
        args["set_header"] = json!(parsed);
    }
    if let Some(rules) = json_array_opt(extract, "Extract rules")? {
        args["extract"] = rules;
    }
    Ok(args)
}

/// The login macro options of the form: `steps` and `extract` (JSON arrays) with
/// `refresh_from`, or the kept browser login; then the indicators.
fn macro_options(
    refresh_from: &str,
    steps: &str,
    extract: &str,
    browser_login: Option<&Value>,
    indicators: [Option<Value>; 2],
) -> Result<Value, String> {
    let mut out = json!({});
    let steps = json_array_opt(steps, "Steps")?;
    let extract = json_array_opt(extract, "Extract")?;
    match (browser_login, refresh_from.trim(), &steps) {
        (Some(b), "", None) => out["browser_login"] = b.clone(),
        (_, from, _) => {
            if !from.is_empty() {
                out["refresh_from"] = json!(from);
            }
            if let Some(s) = steps {
                out["steps"] = s;
            }
            if let Some(e) = extract {
                out["extract"] = e;
            }
        }
    }
    let [logged_in, logged_out] = indicators;
    if let Some(i) = logged_in {
        out["logged_in"] = i;
    }
    if let Some(o) = logged_out {
        out["logged_out"] = o;
    }
    Ok(out)
}

/// `steps` with a step replaying exchange `from` appended.
fn add_step(steps: &str, from: &str) -> Result<String, String> {
    let mut list: Vec<Value> = if steps.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(steps).map_err(|e| format!("Steps: {e}"))?
    };
    list.push(json!({"from": from, "set_header": [], "capture": []}));
    serde_json::to_string_pretty(&list).map_err(|e| e.to_string())
}

/// How the persona logs in again.
fn macro_label(p: &Persona) -> String {
    let steps = |n: i64| {
        if n == 1 {
            "1 step".to_owned()
        } else {
            format!("{n} steps")
        }
    };
    if let Some(b) = &p.browser_login {
        format!("Browser · {} · {}", b.profile, steps(b.steps))
    } else if p.refresh_steps > 1 {
        format!("HTTP · {}", steps(p.refresh_steps))
    } else if let Some(r) = &p.refresh {
        format!("Exchange {r}")
    } else {
        "—".to_owned()
    }
}

/// Remaps a 0-based selection index into `old` by name into `new` (0 when absent).
fn remap_index(old: &[String], ix: usize, new: &[String]) -> usize {
    old.get(ix)
        .and_then(|name| new.iter().position(|x| x == name))
        .unwrap_or(0)
}

/// Remaps a 1-based optional selection index (`0` = None, `i + 1` = `old[i]`) by name into `new`.
fn remap_optional_index(old: &[String], ix: usize, new: &[String]) -> usize {
    ix.checked_sub(1)
        .and_then(|i| old.get(i))
        .and_then(|name| new.iter().position(|x| x == name))
        .map_or(0, |i| i + 1)
}

/// Dropdown index (`0` = None, `i + 1` = `profile-<profiles[i]>`) for a persona's bound tag.
fn tag_index(tag: Option<&str>, profiles: &[String]) -> usize {
    let Some(name) = tag.and_then(|t| t.strip_prefix("profile-")) else {
        return 0;
    };
    profiles.iter().position(|p| p == name).map_or(0, |i| i + 1)
}

/// The `persona.set` arguments of the New persona form; empty optional values are left out.
fn set_args(
    key: &str,
    headers: &str,
    cookies: &str,
    domain: &str,
    tag: Option<&str>,
    refresh_on: &str,
) -> Value {
    let mut args = json!({"key": key, "headers": non_empty_lines(headers)});
    for (k, v) in [("cookies", cookies.trim()), ("domain", domain.trim())] {
        if !v.is_empty() {
            args[k] = json!(v);
        }
    }
    if let Some(tag) = tag.filter(|t| !t.is_empty()) {
        args["tag"] = json!(tag);
    }
    let statuses = csv(refresh_on);
    if !statuses.is_empty() {
        args["refresh_on"] = json!(statuses);
    }
    args
}

pub(in crate::desktop) struct PersonasPanel {
    personas: Vec<Persona>,
    accounts: Vec<String>,
    profiles: Vec<String>,
    table: Entity<TableState<Grid>>,
    /// The selected persona's key.
    selected: Option<String>,
    /// The selected persona with its values shown.
    revealed: Option<Persona>,
    list_task: Option<Task<()>>,
    action_task: Option<Task<()>>,
    error: Option<String>,
    list_error: Option<String>,
    confirm_delete: Option<String>,
    form: Option<Form>,
    form_name: Entity<InputState>,
    form_headers: Entity<EditorState>,
    form_cookies: Entity<InputState>,
    form_domain: Entity<InputState>,
    form_refresh_on: Entity<InputState>,
    /// The login macro: the replayed exchange, the steps and extraction rules (JSON), the
    /// exchange "Add step" appends, and the indicators (status, body, header, URL; in then
    /// out).
    form_refresh_from: Entity<InputState>,
    form_steps: Entity<EditorState>,
    form_extract: Entity<EditorState>,
    form_step_from: Entity<InputState>,
    form_indicators: Vec<Entity<InputState>>,
    /// The account "Log in" uses (index into `accounts`).
    login_account: usize,
    login_from: Entity<InputState>,
    login_body: Entity<EditorState>,
    login_headers_open: bool,
    login_headers: Entity<EditorState>,
    login_extract_open: bool,
    login_extract: Entity<EditorState>,
    debounce: Debounce,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ToolEvent> for PersonasPanel {}

impl PersonasPanel {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let table = grid::state(
            Grid::new(&[
                ("Name", 160.),
                ("Headers", 80.),
                ("Cookies", 80.),
                ("Login", 240.),
                ("Generation", 90.),
            ]),
            window,
            cx,
        );
        let form_name = field("Persona name", window, cx);
        let login_from = field("Exchange id of the login request", window, cx);
        let subscriptions = vec![
            cx.subscribe_in(&table, window, |view, table, e: &TableEvent, _, cx| {
                if let TableEvent::SelectRow(ix) = e
                    && let Some(key) = table.read(cx).delegate().key(*ix)
                    && let Some(p) = view.personas.get(key)
                    && view.selected.as_ref() != Some(&p.key)
                {
                    view.selected = Some(p.key.clone());
                    view.revealed = None;
                    view.form = None;
                    view.confirm_delete = None;
                    cx.notify();
                }
            }),
            cx.subscribe_in(&form_name, window, |view, _, e: &InputEvent, window, cx| {
                if matches!(e, InputEvent::PressEnter { .. }) {
                    view.create(window, cx);
                }
            }),
            cx.subscribe_in(
                &login_from,
                window,
                |view, _, e: &InputEvent, window, cx| {
                    if matches!(e, InputEvent::PressEnter { .. }) {
                        view.login(window, cx);
                    }
                },
            ),
        ];
        Self {
            personas: Vec::new(),
            accounts: Vec::new(),
            profiles: Vec::new(),
            table,
            selected: None,
            revealed: None,
            list_task: None,
            action_task: None,
            error: None,
            list_error: None,
            confirm_delete: None,
            form: None,
            form_name,
            form_headers: cx.new(|cx| {
                EditorState::new(window, cx).placeholder("Authorization: Bearer …\nX-Tenant: a")
            }),
            form_cookies: field("a=b; c=d", window, cx),
            form_domain: field("Cookie domain", window, cx),
            form_refresh_on: field("401, 419, 440", window, cx),
            form_refresh_from: field("Login exchange id (one-step macro)", window, cx),
            form_steps: cx.new(|cx| {
                EditorState::new(window, cx).soft_wrap(true).placeholder(
                    r#"[{"from": "EXCHANGE", "url": "…{{var:csrf}}", "set_header": ["X-CSRF: {{var:csrf}}"], "capture": [{"name": "csrf", "from": {"kind": "body_regex", "pattern": "csrf=(\w+)"}}]}]"#,
                )
            }),
            form_extract: cx.new(|cx| {
                EditorState::new(window, cx).soft_wrap(true).placeholder(
                    r#"[{"from": {"kind": "json_pointer", "pointer": "/token"}, "to": {"kind": "header", "name": "Authorization", "template": "Bearer {}"}}]"#,
                )
            }),
            form_step_from: field("Exchange id", window, cx),
            form_indicators: [
                "Logged in: statuses",
                "Logged in: body regex",
                "Logged in: header regex",
                "Logged in: URL contains",
                "Logged out: statuses",
                "Logged out: body regex",
                "Logged out: header regex",
                "Logged out: URL contains",
            ]
            .into_iter()
            .map(|p| field(p, window, cx))
            .collect(),
            login_account: 0,
            login_from,
            login_body: cx.new(|cx| {
                EditorState::new(window, cx).soft_wrap(true).placeholder(
                    r#"{"user":"{{acct:NAME.email}}","pass":"{{acct:NAME.password}}"}"#,
                )
            }),
            login_headers_open: false,
            login_headers: cx.new(|cx| {
                EditorState::new(window, cx)
                    .soft_wrap(true)
                    .placeholder("Origin: https://app.example\nX-Tenant: a")
            }),
            login_extract_open: false,
            login_extract: cx.new(|cx| {
                EditorState::new(window, cx).soft_wrap(true).placeholder(
                    r#"[{"from":{"kind":"json_pointer","pointer":"/token"},"to":{"kind":"header","name":"Authorization","template":"Bearer {}"}}]"#,
                )
            }),
            debounce: Debounce::default(),
            _subscriptions: subscriptions,
        }
    }

    pub(super) fn ready(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh(window, cx);
    }

    /// Personas, accounts or browser profiles may have changed elsewhere.
    pub(super) fn changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.debounce
            .schedule(window, cx, 300, |view: &mut Self, window, cx| {
                view.refresh(window, cx)
            });
    }

    pub(super) fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.personas.clear();
        self.accounts.clear();
        self.profiles.clear();
        self.selected = None;
        self.revealed = None;
        self.list_task = None;
        self.action_task = None;
        self.error = None;
        self.list_error = None;
        self.confirm_delete = None;
        self.form = None;
        self.login_account = 0;
        self.login_headers_open = false;
        self.login_extract_open = false;
        self.debounce.cancel();
        for f in [
            &self.form_name,
            &self.form_cookies,
            &self.form_domain,
            &self.form_refresh_on,
            &self.login_from,
        ] {
            fill(f, "", window, cx);
        }
        for e in [
            &self.form_headers,
            &self.login_body,
            &self.login_headers,
            &self.login_extract,
        ] {
            e.update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.rebuild_table(cx);
    }

    fn refresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.list_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let personas =
                    live::call::<Items<Persona>>(&mut api, true, "persona.ls", json!({}))
                        .await?
                        .items;
                Ok(Lists {
                    personas,
                    accounts: names(&mut api, "account.ls", "name").await?,
                    profiles: names(&mut api, "browser.ls", "name").await?,
                })
            },
            |view: &mut Self, result: Result<Lists, String>, _, cx| {
                view.list_task = None;
                match result {
                    Ok(lists) => {
                        view.list_error = None;
                        view.login_account =
                            remap_index(&view.accounts, view.login_account, &lists.accounts);
                        if let Some(f) = &mut view.form {
                            f.tag = remap_optional_index(&view.profiles, f.tag, &lists.profiles);
                        }
                        view.personas = lists.personas;
                        view.accounts = lists.accounts;
                        view.profiles = lists.profiles;
                        view.revealed = None;
                        view.rebuild_table(cx);
                    }
                    Err(e) => view.list_error = Some(e),
                }
            },
        ));
    }

    fn rebuild_table(&mut self, cx: &mut Context<Self>) {
        let rows: Vec<GridRow> = self
            .personas
            .iter()
            .enumerate()
            .map(|(i, p)| {
                GridRow::new(
                    i,
                    [
                        p.key.clone(),
                        p.headers.len().to_string(),
                        p.cookies.len().to_string(),
                        macro_label(p),
                        p.generation.to_string(),
                    ],
                )
            })
            .collect();
        let key = self
            .selected
            .as_ref()
            .and_then(|k| self.personas.iter().position(|p| &p.key == k))
            .or_else(|| (!self.personas.is_empty()).then_some(0));
        // Set before the table selects, so its SelectRow event is a no-op.
        self.selected = key.map(|k| self.personas[k].key.clone());
        self.table.update(cx, |t, cx| {
            t.delegate_mut().set_rows(rows);
            match key.and_then(|key| t.delegate().index_of(key)) {
                Some(ix) => t.set_selected_row(ix, cx),
                None => cx.notify(),
            }
        });
        cx.notify();
    }

    fn selected_persona(&self) -> Option<&Persona> {
        let key = self.selected.as_ref()?;
        self.personas.iter().find(|p| &p.key == key)
    }

    /// Runs `f` in the read-write session; `ok` runs on success, then the list reloads.
    fn action(
        &mut self,
        f: &'static str,
        args: Value,
        ok: impl FnOnce(&mut Self, Value, &mut Context<Self>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            f,
            args,
            move |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                match result {
                    Ok(v) => {
                        ok(view, v, cx);
                        view.refresh(window, cx);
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

    fn fail(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.error = Some(message.into());
        cx.notify();
    }

    fn refresh_login(&mut self, key: String, window: &mut Window, cx: &mut Context<Self>) {
        self.action(
            "persona.refresh",
            json!({"key": key}),
            move |_, reply, cx| {
                cx.emit(ToolEvent::Info(format!(
                    "Persona {key} refreshed (generation {})",
                    reply["generation"]
                )))
            },
            window,
            cx,
        );
    }

    /// Shows the selected persona's values (audited), or hides them again.
    fn reveal(&mut self, key: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.revealed.as_ref().is_some_and(|r| r.key == key) {
            self.revealed = None;
            cx.notify();
            return;
        }
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "persona.show",
            json!({"key": key, "reveal": true}),
            |view: &mut Self, result: Result<Persona, String>, _, cx| {
                view.action_task = None;
                match result {
                    Ok(p) => {
                        if view.selected.as_ref() == Some(&p.key) {
                            view.revealed = Some(p);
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

    fn delete(&mut self, key: String, window: &mut Window, cx: &mut Context<Self>) {
        self.confirm_delete = None;
        self.action(
            "persona.rm",
            json!({"key": key}),
            move |_, _, cx| cx.emit(ToolEvent::Info(format!("Deleted persona {key}"))),
            window,
            cx,
        );
    }

    /// "Log in": replays a login exchange with an account's values as the selected persona.
    fn login(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(key) = self.selected.clone() else {
            return;
        };
        if self.action_task.is_some() {
            return;
        }
        let Some(account) = self.accounts.get(self.login_account).cloned() else {
            return self.fail("Create a vault account in Accounts first.", cx);
        };
        let from = self.login_from.read(cx).value().to_string();
        let body = self.login_body.read(cx).value().to_string();
        let headers = self.login_headers.read(cx).value().to_string();
        let extract = self.login_extract.read(cx).value().to_string();
        let args = match login_args(&account, &from, &key, &body, &headers, &extract) {
            Ok(args) => args,
            Err(e) => {
                if e.starts_with("Header ") {
                    self.login_headers_open = true;
                } else if e.starts_with("Extract rules") {
                    self.login_extract_open = true;
                }
                return self.fail(e, cx);
            }
        };
        self.action(
            "persona.login",
            args,
            move |_, reply, cx| {
                cx.emit(ToolEvent::Info(format!(
                    "Persona {key} logged in as {account}: HTTP {}",
                    reply["status"]
                )))
            },
            window,
            cx,
        );
    }

    // MARK: New persona

    fn new_persona(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.form = Some(Form {
            tag: 0,
            edit: None,
            jar: None,
            browser_login: None,
        });
        self.confirm_delete = None;
        self.clear_form(window, cx);
        self.form_name.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn clear_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut inputs = vec![
            self.form_name.clone(),
            self.form_cookies.clone(),
            self.form_domain.clone(),
            self.form_refresh_on.clone(),
            self.form_refresh_from.clone(),
            self.form_step_from.clone(),
        ];
        inputs.extend(self.form_indicators.iter().cloned());
        for f in &inputs {
            fill(f, "", window, cx);
        }
        for e in [&self.form_headers, &self.form_steps, &self.form_extract] {
            e.update(cx, |s, cx| s.set_value("", window, cx));
        }
    }

    /// Edit…: fills the form from `persona.show reveal` (audited): headers, the jar, the login
    /// macro and the indicators.
    fn edit_persona(&mut self, key: String, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        self.action_task = Some(shared::request(
            window,
            cx,
            true,
            "persona.show",
            json!({"key": key, "reveal": true}),
            |view: &mut Self, result: Result<Value, String>, window, cx| {
                view.action_task = None;
                let v = match result {
                    Ok(v) => v,
                    Err(e) => return view.fail(e, cx),
                };
                view.clear_form(window, cx);
                let key = v["key"].as_str().unwrap_or_default().to_owned();
                fill(&view.form_name, key.clone(), window, cx);
                let headers: Vec<String> = v["headers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|h| Some(format!("{}: {}", h[0].as_str()?, h[1].as_str()?)))
                    .collect();
                view.form_headers
                    .update(cx, |s, cx| s.set_value(headers.join("\n"), window, cx));
                let statuses: Vec<String> = v["refresh_on"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|s| s.to_string())
                    .collect();
                fill(&view.form_refresh_on, statuses.join(", "), window, cx);
                let m = &v["macro"];
                fill(
                    &view.form_refresh_from,
                    m["refresh_from"].as_str().unwrap_or_default().to_owned(),
                    window,
                    cx,
                );
                let pretty = |x: &Value| {
                    if x.as_array().is_some_and(|a| !a.is_empty()) {
                        serde_json::to_string_pretty(x).unwrap_or_default()
                    } else {
                        String::new()
                    }
                };
                let (steps, extract) = (pretty(&m["steps"]), pretty(&m["extract"]));
                view.form_steps
                    .update(cx, |s, cx| s.set_value(steps, window, cx));
                view.form_extract
                    .update(cx, |s, cx| s.set_value(extract, window, cx));
                for (half, key) in [(0, "logged_in"), (4, "logged_out")] {
                    let i = &m[key];
                    let statuses: Vec<String> = i["status"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(Value::to_string)
                        .collect();
                    let values = [
                        statuses.join(", "),
                        i["body"].as_str().unwrap_or_default().to_owned(),
                        i["header"].as_str().unwrap_or_default().to_owned(),
                        i["url_contains"].as_str().unwrap_or_default().to_owned(),
                    ];
                    for (j, value) in values.into_iter().enumerate() {
                        let input = view.form_indicators[half + j].clone();
                        fill(&input, value, window, cx);
                    }
                }
                let tag = tag_index(v["tag"].as_str(), &view.profiles);
                view.form = Some(Form {
                    tag,
                    edit: Some(key),
                    jar: v.get("jar").cloned(),
                    browser_login: m.get("browser_login").cloned(),
                });
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// The form's login macro options.
    fn form_macro(&self, form: &Form, cx: &App) -> Result<Value, String> {
        let text = |i: usize| self.form_indicators[i].read(cx).value().to_string();
        let logged_in = indicator(&text(0), &text(1), &text(2), &text(3))?;
        let logged_out = indicator(&text(4), &text(5), &text(6), &text(7))?;
        macro_options(
            &self.form_refresh_from.read(cx).value(),
            &self.form_steps.read(cx).value(),
            &self.form_extract.read(cx).value(),
            form.browser_login.as_ref(),
            [logged_in, logged_out],
        )
    }

    fn add_macro_step(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let from = self.form_step_from.read(cx).value().trim().to_owned();
        if from.is_empty() {
            return self.fail("Enter the exchange id of the step.", cx);
        }
        match add_step(&self.form_steps.read(cx).value(), &from) {
            Ok(text) => {
                self.form_steps
                    .update(cx, |s, cx| s.set_value(text, window, cx));
                fill(&self.form_step_from, "", window, cx);
            }
            Err(e) => self.fail(e, cx),
        }
    }

    fn create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = &self.form else { return };
        if self.action_task.is_some() {
            return;
        }
        let name = self.form_name.read(cx).value().trim().to_owned();
        let headers = self.form_headers.read(cx).value().to_string();
        if !valid_key(&name) {
            return self.fail("Persona names use letters, digits, - _ . (≤ 64).", cx);
        }
        if form.edit.is_none() && self.personas.iter().any(|p| p.key == name) {
            return self.fail(
                format!(
                    "Persona {name} exists. Delete it first: saving replaces its jar and login macro."
                ),
                cx,
            );
        }
        if non_empty_lines(&headers).iter().any(|l| !l.contains(':')) {
            return self.fail("Header lines look like Name: value.", cx);
        }
        let tag = form
            .tag
            .checked_sub(1)
            .and_then(|i| self.profiles.get(i))
            .map(|p| format!("profile-{p}"));
        let cookies = self.form_cookies.read(cx).value().to_string();
        let mut args = set_args(
            &name,
            &headers,
            &cookies,
            &self.form_domain.read(cx).value(),
            tag.as_deref(),
            &self.form_refresh_on.read(cx).value(),
        );
        if cookies.trim().is_empty()
            && let Some(jar) = &form.jar
        {
            args["cookies"] = jar.clone();
        }
        match self.form_macro(form, cx) {
            Ok(Value::Object(m)) => {
                for (k, v) in m {
                    args[k] = v;
                }
            }
            Ok(_) => {}
            Err(e) => return self.fail(e, cx),
        }
        let verb = if form.edit.is_some() {
            "Saved"
        } else {
            "Created"
        };
        self.action(
            "persona.set",
            args,
            move |view, _, cx| {
                view.form = None;
                view.selected = Some(name.clone());
                cx.emit(ToolEvent::Info(format!("{verb} persona {name}")));
            },
            window,
            cx,
        );
    }

    // MARK: Rendering

    fn toolbar(&self, cx: &Context<Self>) -> Div {
        let summary = match self.personas.len() {
            1 => "1 persona".to_owned(),
            n => format!("{n} personas"),
        };
        widgets::toolbar(cx)
            .child(
                widgets::button("persona-new", "New persona…", cx)
                    .primary()
                    .icon(IconName::Plus)
                    .disabled(self.form.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.new_persona(window, cx))),
            )
            .child(
                widgets::button("persona-refresh", "Refresh", cx)
                    .ghost()
                    .icon(IconName::RefreshCw)
                    .disabled(self.list_task.is_some())
                    .on_click(cx.listener(|view, _, window, cx| view.refresh(window, cx))),
            )
            .child(div().flex_1())
            .child(widgets::label(summary, cx))
    }

    fn detail(&self, p: &Persona, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let busy = self.action_task.is_some();
        let revealed = self.revealed.as_ref().filter(|r| r.key == p.key);
        let shown = revealed.unwrap_or(p);
        let mono = |id: (&'static str, usize), text: String| {
            div()
                .min_w_0()
                .font_family(t.mono_font_family.clone())
                .child(SelectableText::new(id, text))
        };
        let indicator = |v: Option<&Value>| v.map_or_else(|| "—".to_owned(), Value::to_string);
        let props = v_flex()
            .gap_1()
            .child(widgets::prop("Name", p.key.clone(), cx))
            .child(widgets::prop("Generation", p.generation.to_string(), cx))
            .child(widgets::prop("Login", macro_label(p), cx))
            .when_some(p.browser_login.as_ref(), |el, b| {
                el.child(widgets::prop("Success URL", b.success_url.clone(), cx))
            })
            .child(widgets::prop(
                "Logged in if",
                indicator(p.logged_in.as_ref()),
                cx,
            ))
            .child(widgets::prop(
                "Logged out if",
                indicator(p.logged_out.as_ref()),
                cx,
            ));
        let headers = v_flex()
            .gap_1()
            .child(widgets::prop_label("Headers", cx))
            .when(shown.headers.is_empty(), |el| {
                el.child(div().text_color(t.muted_foreground).child("—"))
            })
            .children(
                shown
                    .headers
                    .iter()
                    .enumerate()
                    .map(|(i, (k, v))| mono(("persona-header", i), format!("{k}: {v}"))),
            );
        let cookies = v_flex()
            .gap_1()
            .child(widgets::prop_label("Cookies", cx))
            .when(shown.cookies.is_empty(), |el| {
                el.child(div().text_color(t.muted_foreground).child("—"))
            })
            .children(shown.cookies.iter().enumerate().map(|(i, c)| {
                mono(
                    ("persona-cookie", i),
                    format!("{}={} · {} {}", c.name, c.value, c.domain, c.path),
                )
            }));
        let (refresh, reveal, delete) = (p.key.clone(), p.key.clone(), p.key.clone());
        let edit = p.key.clone();
        let actions = h_flex()
            .flex_wrap()
            .gap_2()
            .child(
                widgets::button("persona-edit", "Edit…", cx)
                    .disabled(busy || p.missing)
                    .tooltip("Reveals the values (audited) to edit them")
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.edit_persona(edit.clone(), window, cx)
                    })),
            )
            .child(
                widgets::button("persona-refresh-login", "Refresh login", cx)
                    .icon(IconName::RefreshCw)
                    .disabled(busy || (p.refresh.is_none() && p.browser_login.is_none()))
                    .tooltip("Replay the login macro now")
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.refresh_login(refresh.clone(), window, cx)
                    })),
            )
            .child(
                widgets::button(
                    "persona-reveal",
                    if revealed.is_some() {
                        "Hide values"
                    } else {
                        "Reveal values"
                    },
                    cx,
                )
                .icon(IconName::Eye)
                .disabled(busy || p.missing)
                .on_click(
                    cx.listener(move |view, _, window, cx| view.reveal(reveal.clone(), window, cx)),
                ),
            )
            .child(
                widgets::button("persona-delete", "Delete…", cx)
                    .danger()
                    .icon(IconName::Delete)
                    .disabled(busy)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.confirm_delete = Some(delete.clone());
                        cx.notify();
                    })),
            );
        let confirm = (self.confirm_delete.as_ref() == Some(&p.key)).then(|| {
            let rm = p.key.clone();
            confirm_box(
                format!("Delete persona \u{201c}{}\u{201d}?", p.key),
                "Its cookie jar and login macro are deleted too.",
                widgets::button("persona-delete-cancel", "Cancel", cx).on_click(cx.listener(
                    |view, _, _, cx| {
                        view.confirm_delete = None;
                        cx.notify();
                    },
                )),
                widgets::button("persona-delete-confirm", "Delete", cx)
                    .danger()
                    .disabled(busy)
                    .on_click(
                        cx.listener(move |view, _, window, cx| view.delete(rm.clone(), window, cx)),
                    ),
                cx,
            )
        });
        let accounts: Vec<SharedString> = self.accounts.iter().map(|a| a.clone().into()).collect();
        let login = v_flex()
            .gap_3()
            .child(widgets::heading("Log in with an account", cx))
            .child(if accounts.is_empty() {
                widgets::label("No vault accounts. Create one in Accounts.", cx)
            } else {
                group(
                    "Account",
                    h_flex().child(widgets::choice_list(
                        "persona-login-account",
                        accounts,
                        self.login_account,
                        cx,
                        |view: &mut Self, i, _, cx| {
                            view.login_account = i;
                            cx.notify();
                        },
                    )),
                    cx,
                )
            })
            .child(group(
                "Login exchange",
                widgets::input(&self.login_from, "Login exchange", cx),
                cx,
            ))
            .child(group(
                "Body template",
                editor_box(&self.login_body, "Body template", 90., false, cx),
                cx,
            ))
            .child({
                let has_headers = !non_empty_lines(&self.login_headers.read(cx).value()).is_empty();
                let open = self.login_headers_open;
                let label = if has_headers {
                    "Headers (set)"
                } else {
                    "Headers"
                };
                v_flex()
                    .gap_1()
                    .child(
                        h_flex().child(
                            widgets::button("persona-login-headers-toggle", label, cx)
                                .ghost()
                                .icon(if open {
                                    IconName::ChevronDown
                                } else {
                                    IconName::ChevronRight
                                })
                                .tooltip("Override request headers for this login (Name: value, one per line)")
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.login_headers_open = !view.login_headers_open;
                                    cx.notify();
                                })),
                        ),
                    )
                    .when(open, |el| {
                        el.child(editor_box(
                            &self.login_headers,
                            "Login headers",
                            80.,
                            false,
                            cx,
                        ))
                    })
            })
            .child({
                let has_extract = !self.login_extract.read(cx).value().trim().is_empty();
                let open = self.login_extract_open;
                let label = if has_extract {
                    "Extract rules (set)"
                } else {
                    "Extract rules"
                };
                v_flex()
                    .gap_1()
                    .child(
                        h_flex().child(
                            widgets::button("persona-login-extract-toggle", label, cx)
                                .ghost()
                                .icon(if open {
                                    IconName::ChevronDown
                                } else {
                                    IconName::ChevronRight
                                })
                                .tooltip("JSON array of extraction rules applied to the login response")
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.login_extract_open = !view.login_extract_open;
                                    cx.notify();
                                })),
                        ),
                    )
                    .when(open, |el| {
                        el.child(editor_box(
                            &self.login_extract,
                            "Login extract rules",
                            90.,
                            false,
                            cx,
                        ))
                    })
            })
            .child(
                h_flex().child(
                    widgets::button("persona-login", "Log in", cx)
                        .primary()
                        .loading(busy)
                        .disabled(busy || self.accounts.is_empty())
                        .on_click(cx.listener(|view, _, window, cx| view.login(window, cx))),
                ),
            );
        v_flex()
            .gap_4()
            .child(
                div()
                    .min_w_0()
                    .truncate()
                    .typeset(TITLE)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(p.key.clone()),
            )
            .child(props)
            .child(headers)
            .child(cookies)
            .child(actions)
            .children(confirm)
            .child(login)
    }

    fn form(&self, form: &Form, cx: &Context<Self>) -> Div {
        let busy = self.action_task.is_some();
        let mut tags: Vec<SharedString> = vec!["None".into()];
        tags.extend(
            self.profiles
                .iter()
                .map(|p| SharedString::from(format!("profile-{p}"))),
        );
        let editing = form.edit.is_some();
        v_flex()
            .gap_4()
            .child(widgets::heading(if editing { "Edit persona" } else { "New persona" }, cx))
            .child(group(
                "Name",
                widgets::input(&self.form_name, "Persona name", cx).disabled(editing),
                cx,
            ))
            .child(group(
                "Headers",
                editor_box(&self.form_headers, "Headers", 90., false, cx),
                cx,
            ))
            .child(group(
                "Cookies",
                h_flex()
                    .gap_1()
                    .child(div().flex_1().min_w_0().child(widgets::input(&self.form_cookies, "Cookies", cx)))
                    .when(editing && form.jar.is_some(), |el| {
                        el.child(widgets::help_text(
                            "cookies-keep-help",
                            "Cookies",
                            "Cookies empty: the current jar is kept.",
                        ))
                    }),
                cx,
            ))
            .child(group(
                "Cookie domain",
                widgets::input(&self.form_domain, "Cookie domain", cx),
                cx,
            ))
            .child(group(
                "Learn from traffic of",
                h_flex().child(widgets::choice_list(
                    "persona-tag",
                    tags,
                    form.tag,
                    cx,
                    |view: &mut Self, i, _, cx| {
                        if let Some(f) = &mut view.form {
                            f.tag = i;
                        }
                        cx.notify();
                    },
                )),
                cx,
            ))
            .child(group(
                "Refresh on",
                widgets::input(&self.form_refresh_on, "Refresh on statuses", cx),
                cx,
            ))
            .child(
                h_flex()
                    .gap_1()
                    .child(widgets::heading("Login macro", cx))
                    .when(form.browser_login.is_some(), |el| {
                        el.child(widgets::help_text(
                            "login-macro-help",
                            "Login macro",
                            "A browser login is kept as recorded (edit it in Login recorder); steps below replace it.",
                        ))
                    }),
            )
            .child(group(
                "Refresh from",
                widgets::input(&self.form_refresh_from, "Refresh from exchange", cx),
                cx,
            ))
            .child(group(
                "Steps (JSON)",
                editor_box(&self.form_steps, "Macro steps", 120., false, cx),
                cx,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(widgets::input(&self.form_step_from, "Step exchange", cx)))
                    .child(
                        widgets::button("persona-add-step", "Add step", cx)
                            .ghost()
                            .on_click(cx.listener(|view, _, window, cx| view.add_macro_step(window, cx))),
                    ),
            )
            .child(group(
                "Extract (JSON)",
                editor_box(&self.form_extract, "Macro extract", 80., false, cx),
                cx,
            ))
            .child(widgets::heading("Session indicators", cx))
            .children(self.form_indicators.iter().map(|f| widgets::input(f, "Indicator", cx)))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        widgets::button(
                            "persona-create",
                            match (busy, editing) {
                                (true, _) => "Saving…",
                                (false, true) => "Save",
                                (false, false) => "Create",
                            },
                            cx,
                        )
                        .primary()
                        .loading(busy)
                        .disabled(busy)
                        .on_click(cx.listener(|view, _, window, cx| view.create(window, cx))),
                    )
                    .child(
                        widgets::button("persona-cancel", "Cancel", cx)
                            .disabled(busy)
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.form = None;
                                cx.notify();
                            })),
                    ),
            )
    }
}

impl Render for PersonasPanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let side_content = match (&self.form, self.selected_persona()) {
            (Some(form), _) => self.form(form, cx),
            (None, Some(p)) => self.detail(p, cx),
            (None, None) => div()
                .text_color(t.muted_foreground)
                .child("Select a persona."),
        };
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
                    h_resizable("personas-split")
                        .child(resizable_panel().child(if self.personas.is_empty() {
                            widgets::empty(
                                "No personas",
                                "Create one to replay requests as a user, or record a browser login in Login recorder.",
                                cx,
                            )
                            .child(
                                widgets::button("persona-empty-new", "New persona…", cx)
                                    .primary()
                                    .disabled(self.form.is_some())
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.new_persona(window, cx)
                                    })),
                            )
                            .into_any_element()
                        } else {
                            grid::table(&self.table, cx)
                                .accessibility_label("Personas")
                                .into_any_element()
                        }))
                        .child(
                            resizable_panel()
                                .size(px(380.))
                                .size_range(px(300.)..px(600.))
                                .child(side("personas-side", side_content, cx)),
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
    fn login_labels_name_the_macro() {
        let mut p = Persona::default();
        assert_eq!(macro_label(&p), "—");
        p.refresh = Some("e1".into());
        p.refresh_steps = 1;
        assert_eq!(macro_label(&p), "Exchange e1");
        p.refresh_steps = 3;
        assert_eq!(macro_label(&p), "HTTP · 3 steps");
        p.browser_login = Some(BrowserLogin {
            profile: "desktop".into(),
            steps: 4,
            success_url: "/home".into(),
        });
        assert_eq!(macro_label(&p), "Browser · desktop · 4 steps");
        if let Some(b) = &mut p.browser_login {
            b.steps = 1;
        }
        assert_eq!(macro_label(&p), "Browser · desktop · 1 step");
    }

    #[test]
    fn macro_options_and_indicators() {
        assert_eq!(indicator("", " ", "", "").unwrap(), None);
        assert_eq!(
            indicator("200, 302", "Sign out", "", "/account").unwrap(),
            Some(json!({"status": [200, 302], "body": "Sign out", "url_contains": "/account"}))
        );
        assert!(indicator("ok", "", "", "").is_err());
        let browser = json!({"profile": "p", "steps": []});
        assert_eq!(
            macro_options("", "", "", Some(&browser), [None, None]).unwrap(),
            json!({"browser_login": browser}),
            "an untouched browser login is kept"
        );
        let steps = add_step("", "e1").unwrap();
        let out = macro_options(
            "e2",
            &steps,
            "[]",
            Some(&browser),
            [Some(json!({"status": [200]})), None],
        )
        .unwrap();
        assert_eq!(out["refresh_from"], "e2");
        assert_eq!(out["steps"][0]["from"], "e1");
        assert!(out.get("extract").is_none() && out.get("browser_login").is_none());
        assert_eq!(out["logged_in"], json!({"status": [200]}));
        assert!(macro_options("", "{}", "", None, [None, None]).is_err());
    }

    #[test]
    fn set_args_leave_out_empty_values() {
        assert_eq!(
            set_args(
                "bob",
                "Authorization: Bearer x\n\n",
                "a=b",
                "t.com",
                Some("profile-desktop"),
                "401, 419"
            ),
            json!({"key":"bob","headers":["Authorization: Bearer x"],"cookies":"a=b","domain":"t.com","tag":"profile-desktop","refresh_on":["401","419"]})
        );
        assert_eq!(
            set_args("bob", "", " ", "", None, ""),
            json!({"key":"bob","headers":[]})
        );
    }

    #[test]
    fn personas_deserialize_from_the_daemon_summary() {
        let p: Persona = serde_json::from_value(json!({
            "key": "bob", "generation": 2,
            "headers": [["Authorization", "Bea…"]],
            "cookies": [{"name": "s", "value": "x…", "domain": "t.com", "path": "/"}],
            "refresh": null, "refresh_steps": 0, "browser_login": null,
            "logged_in": null, "logged_out": {"status": 401}
        }))
        .unwrap();
        assert_eq!(p.headers, [("Authorization".to_owned(), "Bea…".to_owned())]);
        assert_eq!(p.cookies[0].domain, "t.com");
        assert!(p.logged_out.is_some());
    }

    #[test]
    fn dropdown_remapping_preserves_selection_by_name() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let old_accts = s(&["alice", "bob", "carol"]);
        // Inserting an earlier account shifts "bob" from 1 -> 2.
        assert_eq!(
            remap_index(&old_accts, 1, &s(&["aardvark", "alice", "bob", "carol"])),
            2
        );
        // Deleting an earlier account shifts "bob" from 1 -> 0.
        assert_eq!(remap_index(&old_accts, 1, &s(&["bob", "carol"])), 0);
        // Deleting the selected account falls back to 0.
        assert_eq!(remap_index(&old_accts, 1, &s(&["alice", "carol"])), 0);

        let old_profiles = s(&["desktop", "mobile"]);
        // 0 ("None") stays 0 even when profiles change.
        assert_eq!(
            remap_optional_index(&old_profiles, 0, &s(&["alpha", "desktop", "mobile"])),
            0
        );
        // 2 ("profile-mobile") follows "mobile" to index 3 after insertion.
        assert_eq!(
            remap_optional_index(&old_profiles, 2, &s(&["alpha", "desktop", "mobile"])),
            3
        );
        // Removed profile resets to 0 ("None").
        assert_eq!(remap_optional_index(&old_profiles, 2, &s(&["desktop"])), 0);

        // `persona.show` tag matching against `profile-<name>`.
        let profiles = s(&["desktop", "mobile"]);
        assert_eq!(tag_index(Some("profile-mobile"), &profiles), 2);
        assert_eq!(tag_index(Some("profile-desktop"), &profiles), 1);
        assert_eq!(tag_index(Some("profile-gone"), &profiles), 0);
        assert_eq!(tag_index(Some("custom-tag"), &profiles), 0);
        assert_eq!(tag_index(None, &profiles), 0);
    }

    #[test]
    fn login_args_validate_and_omit_empty_overrides() {
        assert_eq!(
            login_args("alice", " e1 ", "alice", "", "", "").expect("minimal"),
            json!({"account": "alice", "from": "e1", "persona": "alice"})
        );
        let rules = r#"[{"from":{"kind":"json_pointer","pointer":"/t"},"to":{"kind":"header","name":"Authorization","template":"Bearer {}"}}]"#;
        let full = login_args(
            "alice",
            "e1",
            "p1",
            "{\"u\":\"a\"}",
            "Origin: https://app.example\n\nX-Tenant: a",
            rules,
        )
        .expect("full");
        assert_eq!(
            full,
            json!({
                "account": "alice",
                "from": "e1",
                "persona": "p1",
                "body": "{\"u\":\"a\"}",
                "set_header": ["Origin: https://app.example", "X-Tenant: a"],
                "extract": serde_json::from_str::<Value>(rules).expect("rules json"),
            })
        );
        assert!(login_args("alice", " ", "p1", "", "", "").is_err());
        assert!(login_args("alice", "e1", "p1", "", "bad-header", "").is_err());
        assert!(login_args("alice", "e1", "p1", "", ": val", "").is_err());
        assert!(login_args("alice", "e1", "p1", "", "", "{}").is_err());
        assert_eq!(
            login_args("alice", "e1", "p1", "", "", "[]")
                .expect("empty array")
                .get("extract"),
            None
        );
    }
}

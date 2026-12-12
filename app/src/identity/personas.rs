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

/// The New persona form.
struct Form {
    /// 0 = learn from no traffic, else the browser profile index plus one.
    tag: usize,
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
    /// The account "Log in" uses (index into `accounts`).
    login_account: usize,
    login_from: Entity<InputState>,
    login_body: Entity<EditorState>,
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
            login_account: 0,
            login_from,
            login_body: cx.new(|cx| {
                EditorState::new(window, cx).soft_wrap(true).placeholder(
                    r#"{"user":"{{acct:NAME.email}}","pass":"{{acct:NAME.password}}"}"#,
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
        for e in [&self.form_headers, &self.login_body] {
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
                        view.personas = lists.personas;
                        view.accounts = lists.accounts;
                        view.profiles = lists.profiles;
                        view.revealed = None;
                        if view.login_account >= view.accounts.len() {
                            view.login_account = 0;
                        }
                        if let Some(f) = &mut view.form
                            && f.tag > view.profiles.len()
                        {
                            f.tag = 0;
                        }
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
        let from = self.login_from.read(cx).value().trim().to_owned();
        if from.is_empty() {
            return self.fail("Enter the exchange id of the login request.", cx);
        }
        let body = self.login_body.read(cx).value().trim().to_owned();
        let mut args = json!({"account": account, "from": from, "persona": key});
        if !body.is_empty() {
            args["body"] = json!(body);
        }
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
        self.form = Some(Form { tag: 0 });
        self.confirm_delete = None;
        for f in [
            &self.form_name,
            &self.form_cookies,
            &self.form_domain,
            &self.form_refresh_on,
        ] {
            fill(f, "", window, cx);
        }
        self.form_headers
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.form_name.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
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
        if self.personas.iter().any(|p| p.key == name) {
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
        let args = set_args(
            &name,
            &headers,
            &self.form_cookies.read(cx).value(),
            &self.form_domain.read(cx).value(),
            tag.as_deref(),
            &self.form_refresh_on.read(cx).value(),
        );
        self.action(
            "persona.set",
            args,
            move |view, _, cx| {
                view.form = None;
                view.selected = Some(name.clone());
                cx.emit(ToolEvent::Info(format!("Created persona {name}")));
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
        let actions = h_flex()
            .flex_wrap()
            .gap_2()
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
        v_flex()
            .gap_4()
            .child(widgets::heading("New persona", cx))
            .child(group(
                "Name",
                widgets::input(&self.form_name, "Persona name", cx),
                cx,
            ))
            .child(group(
                "Headers",
                editor_box(&self.form_headers, "Headers", 90., false, cx),
                cx,
            ))
            .child(group(
                "Cookies",
                widgets::input(&self.form_cookies, "Cookies", cx),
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
                    .gap_2()
                    .child(
                        widgets::button(
                            "persona-create",
                            if busy { "Creating…" } else { "Create" },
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
                                "Create one with New persona…, or record a browser login in Login recorder.",
                                cx,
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
}
